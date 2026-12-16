"""점검 함수가 실제로 호출한 명령을 항목별로 모은다."""


class Trace:
    def begin_trace(self) -> None:
        self._trace_on = True
        self._trace = []

    def end_trace(self) -> list[str]:
        self._trace_on = False
        found = list(getattr(self, "_trace", []))
        self._trace = []
        return found

    def trace(self, command: str) -> None:
        if not getattr(self, "_trace_on", False):
            return
        text = " ".join(str(command).split())
        bucket = getattr(self, "_trace", None)
        if bucket is None:
            return
        if text and text not in bucket and len(bucket) < 40:
            bucket.append(text)
