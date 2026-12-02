
from datetime import datetime, timezone
from threading import Lock

import config

from security.commands import verify_command


class RefrigerationController:
    """Simulated controller accepting authorised signed commands."""

    def __init__(self):
        self.controller_id = config.CONTROLLER_ID
        self._current_temperature = config.DEFROST_TEMP
        self._executed_command_ids = set()
        self._execution_lock = Lock()

    @property
    def current_temperature(self):
        return self._current_temperature

    def execute_command(self, message, signature, authenticated_user):
        """Verify, authorise and execute a signed refrigeration command."""

        if (
            not isinstance(authenticated_user, str)
            or not authenticated_user.strip()
        ):
            raise PermissionError("Authentication required")

        command = verify_command(message, signature)

        if command["engineer"] != authenticated_user:
            raise PermissionError("Command engineer mismatch")

        if command["controller_id"] != self.controller_id:
            raise ValueError("Controller identifier mismatch")

        if command["action"] != "SET_TEMPERATURE":
            raise ValueError("Unsupported controller action")

        temperature = command["temperature"]

        if not config.MIN_TEMP <= temperature <= config.MAX_TEMP:
            raise ValueError("Unsafe controller temperature")

        timestamp = datetime.fromisoformat(
            command["timestamp"]
        )

        command_id = command["command_id"]

        with self._execution_lock:

            now = datetime.now(timezone.utc)

            age_seconds = (
                now - timestamp
            ).total_seconds()

            if age_seconds > config.COMMAND_MAX_AGE_SECONDS:
                raise ValueError("Command has expired")

            if age_seconds < -config.COMMAND_FUTURE_TOLERANCE_SECONDS:
                raise ValueError("Command timestamp is in the future")

            if command_id in self._executed_command_ids:
                raise ValueError("Replay attack detected")

            self._executed_command_ids.add(command_id)

            self._current_temperature = temperature

            return self._current_temperature
