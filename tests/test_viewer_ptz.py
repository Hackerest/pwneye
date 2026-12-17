import time
import unittest
from unittest.mock import patch

from pwneye.core.network import onvif
from pwneye.core.types import ViewerOnvifContext


def _wait_for(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class FakePtzController:
    instances = []

    def __init__(self, context):
        self.context = context
        self.moves = []
        self.stops = 0
        self.prepared = 0
        self.position = (0.125, -0.25)
        FakePtzController.instances.append(self)

    def _ensure_ready(self):
        self.prepared += 1
        return True

    def move(self, *, pan=0.0, tilt=0.0):
        self.moves.append((pan, tilt))
        return True

    def stop(self):
        self.stops += 1
        return True

    def current_position(self):
        return self.position


class AsyncPtzControllerTests(unittest.TestCase):
    def setUp(self):
        FakePtzController.instances = []
        self.context = ViewerOnvifContext(
            host="192.0.2.5",
            port=80,
            username="admin",
            password="secret",
            ptz_supported=True,
        )

    def _create(self):
        patcher = patch.object(onvif, "PtzController", FakePtzController)
        patcher.start()
        self.addCleanup(patcher.stop)
        controller = onvif.AsyncPtzController(
            self.context, poll_interval=0.1, stop_timeout=1.0
        )
        self.addCleanup(controller.shutdown)
        return controller

    def test_motion_worker_coalesces_and_stops_in_background(self):
        controller = self._create()
        motion, status = FakePtzController.instances[:2]
        self.assertTrue(_wait_for(lambda: motion.prepared >= 1))

        start = time.monotonic()
        controller.set_motion(pan=0.6, tilt=0.0)
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertTrue(_wait_for(lambda: (0.6, 0.0) in motion.moves))

        controller.set_motion(pan=-0.6, tilt=0.6)
        self.assertTrue(_wait_for(lambda: motion.moves[-1] == (-0.6, 0.6)))

        controller.stop_motion(wait=True)
        self.assertGreaterEqual(motion.stops, 1)

    def test_position_polling_uses_cached_value(self):
        controller = self._create()
        motion, status = FakePtzController.instances[:2]
        self.assertTrue(_wait_for(lambda: motion.prepared >= 1))

        self.assertIsNone(controller.get_position())
        controller.start_tracking()
        self.assertTrue(_wait_for(lambda: controller.get_position() == (0.125, -0.25)))
        self.assertGreaterEqual(status.prepared, 1)

        controller.stop_tracking()
        self.assertIsNone(controller.get_position())

    def test_shutdown_stops_camera_after_motion(self):
        controller = self._create()
        motion, _status = FakePtzController.instances[:2]
        self.assertTrue(_wait_for(lambda: motion.prepared >= 1))

        controller.set_motion(pan=0.6, tilt=0.0)
        self.assertTrue(_wait_for(lambda: motion.moves))
        controller.shutdown()
        self.assertGreaterEqual(motion.stops, 1)


if __name__ == "__main__":
    unittest.main()
