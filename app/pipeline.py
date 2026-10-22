from __future__ import annotations

import queue
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable

from .database import Database
from .detection import DetectorEngine
from .events import Detection, TelemetryEvent

_UNPREPARED = object()


class _ProcessFailure(Exception):
    def __init__(self, detections: list[Detection], cause: Exception):
        super().__init__(type(cause).__name__)
        self.detections = detections
        self.cause = cause


class EventPipeline:
    """Bounded single-process queue. Overload is explicit; memory use cannot grow with packet rate."""
    def __init__(self, database: Database, detector: DetectorEngine,
                 on_detection: Callable[[Detection, str], None], capacity: int = 10000,
                 on_processing_failure: Callable[[TelemetryEvent, Exception], None] | None = None):
        self.database = database
        self.detector = detector
        self.on_detection = on_detection
        self.on_processing_failure = on_processing_failure
        self.queue: queue.Queue[TelemetryEvent] = queue.Queue(maxsize=max(100, capacity))
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.counts: Counter[str] = Counter()
        self.failed_by_sensor: Counter[str] = Counter()
        self._lock = threading.Lock()
        self._recent: OrderedDict[tuple[str, str], None] = OrderedDict()

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="campuswatch-event-pipeline", daemon=True)
        self.thread.start()

    def submit(self, event: TelemetryEvent) -> bool:
        try:
            self.queue.put_nowait(event)
            with self._lock:
                self.counts["accepted"] += 1
            return True
        except queue.Full:
            with self._lock:
                self.counts["dropped"] += 1
            return False

    def submit_and_wait(self, event: TelemetryEvent, timeout: float = 20.0) -> bool:
        """Acknowledge a local durable source only after its processed receipt is committed."""
        if not self.submit(event):
            return False
        deadline = time.monotonic() + max(0.1, timeout)
        while time.monotonic() < deadline:
            if self.database.has_event(event.sensor_id, str(event.event_id)):
                return True
            if not self.thread or not self.thread.is_alive():
                return False
            time.sleep(0.025)
        return False

    def _run(self) -> None:
        while not self.stop_event.is_set() or not self.queue.empty():
            try:
                event = self.queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                detections = _UNPREPARED
                for attempt in range(3):
                    try:
                        self._process(event, detections)
                        break
                    except Exception as exc:  # keep one malformed adapter event from killing the pipeline
                        if isinstance(exc, _ProcessFailure):
                            detections = exc.detections
                            failure = exc.cause
                        else:
                            failure = exc
                        if attempt < 2:
                            with self._lock:
                                self.counts["processing_retries"] += 1
                            time.sleep(0.1 * (attempt + 1))
                            continue
                        with self._lock:
                            self.counts["failed"] += 1
                            self.failed_by_sensor[event.sensor_id] += 1
                        if self.on_processing_failure is not None:
                            try:
                                self.on_processing_failure(event, failure)
                            except Exception as callback_error:
                                print(f"CampusWatch sensor failure callback failed ({type(callback_error).__name__})")
                        print(f"CampusWatch event processing failed after retries ({type(failure).__name__})")
            finally:
                self.queue.task_done()

    def _process(self, event: TelemetryEvent, prepared_detections=_UNPREPARED) -> None:
        key = (event.sensor_id, str(event.event_id))
        if key in self._recent:
            with self._lock:
                self.counts["duplicate"] += 1
            return
        if self.database.has_event(*key):
            self._remember(key)
            with self._lock:
                self.counts["duplicate"] += 1
            return
        detections = (self.detector.observe(event) if prepared_detections is _UNPREPARED
                      else prepared_detections)
        try:
            for detection in detections:
                self.on_detection(detection, str(event.event_id))
            if not self.database.claim_event(*key):
                with self._lock:
                    self.counts["duplicate"] += 1
                return
        except Exception as exc:
            # Preserve retryability. Incident writes are independently idempotent by event/rule.
            self._recent.pop(key, None)
            raise _ProcessFailure(detections, exc) from exc
        self._remember(key)
        with self._lock:
            self.counts["processed"] += 1
            self.counts["detections"] += len(detections)

    def _remember(self, key: tuple[str, str]) -> None:
        self._recent[key] = None
        self._recent.move_to_end(key)
        while len(self._recent) > self.queue.maxsize * 10:
            self._recent.popitem(last=False)

    def stop(self, timeout: float = 10.0) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=max(0.1, timeout))
            if self.thread.is_alive():
                raise RuntimeError("Event pipeline did not drain before shutdown timeout")
            self.thread = None

    def health(self) -> dict:
        with self._lock:
            counts = dict(self.counts)
            failed_by_sensor = dict(self.failed_by_sensor)
        return {"state": "running" if self.thread and self.thread.is_alive() else "stopped",
                "queue_depth": self.queue.qsize(), "queue_capacity": self.queue.maxsize,
                "failed_by_sensor": failed_by_sensor, **counts}
