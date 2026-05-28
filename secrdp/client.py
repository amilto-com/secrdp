from __future__ import annotations

import platform
from dataclasses import dataclass


class SecurityViolationError(ValueError):
    pass


@dataclass(frozen=True)
class ConnectionSecurityPolicy:
    no_screenshot_allowed: bool = True
    no_audio_recording_allowed: bool = True
    smartcard_mandatory: bool = True


class SimpleMultiPlatformRDPClient:
    def __init__(self, system_name: str | None = None) -> None:
        self.system_name = (system_name or platform.system()).lower()
        self.security_policy = ConnectionSecurityPolicy()

    def connect(
        self,
        host: str,
        username: str,
        *,
        allow_screenshot: bool = False,
        allow_audio_recording: bool = False,
        smartcard_present: bool = True,
    ) -> dict:
        violations: list[str] = []
        if allow_screenshot and self.security_policy.no_screenshot_allowed:
            violations.append("Screenshots are not allowed.")
        if allow_audio_recording and self.security_policy.no_audio_recording_allowed:
            violations.append("Audio recording is not allowed.")
        if self.security_policy.smartcard_mandatory and not smartcard_present:
            violations.append("Smartcard is mandatory.")

        if violations:
            raise SecurityViolationError(" ".join(violations))

        return {
            "host": host,
            "username": username,
            "platform": self.system_name,
            "command": self._build_command(host=host, username=username),
            "security_policy": self.security_policy,
        }

    def _build_command(self, *, host: str, username: str) -> list[str]:
        if self.system_name == "windows":
            return ["mstsc", f"/v:{host}"]
        if self.system_name == "darwin":
            return ["open", "-a", "Microsoft Remote Desktop", f"rdp://full%20address=s:{host}&username=s:{username}"]

        return [
            "xfreerdp",
            f"/v:{host}",
            f"/u:{username}",
            "/sound:off",
            "/microphone:off",
            "/smartcard",
        ]
