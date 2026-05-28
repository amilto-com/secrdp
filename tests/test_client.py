import unittest

from secrdp import SecurityViolationError, SimpleMultiPlatformRDPClient


class TestSimpleMultiPlatformRDPClient(unittest.TestCase):
    def setUp(self) -> None:
        self.client = SimpleMultiPlatformRDPClient(system_name="linux")

    def test_connect_rejects_screenshot(self) -> None:
        with self.assertRaisesRegex(SecurityViolationError, "Screenshots are not allowed."):
            self.client.connect(
                host="rdp.example.com",
                username="alice",
                allow_screenshot=True,
            )

    def test_connect_rejects_audio_recording(self) -> None:
        with self.assertRaisesRegex(SecurityViolationError, "Audio recording is not allowed."):
            self.client.connect(
                host="rdp.example.com",
                username="alice",
                allow_audio_recording=True,
            )

    def test_connect_requires_smartcard(self) -> None:
        with self.assertRaisesRegex(SecurityViolationError, "Smartcard is mandatory."):
            self.client.connect(
                host="rdp.example.com",
                username="alice",
                smartcard_present=False,
            )

    def test_connect_builds_linux_command_with_secure_flags(self) -> None:
        result = self.client.connect(host="rdp.example.com", username="alice")

        self.assertIn("/sound:off", result["command"])
        self.assertIn("/microphone:off", result["command"])
        self.assertIn("/smartcard", result["command"])


if __name__ == "__main__":
    unittest.main()
