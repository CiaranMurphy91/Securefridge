#Simulates a refridgeration controller  that validates and executes
#authorised signed commands while preventing replay attacks.
from datetime import datetime, timezone
from threading import Lock

import config
import database
import sqlite3

from security.commands import verify_command


class RefrigerationController:
    """Simulated controller accepting authorised signed commands."""
    #Returns the current temperature of the simulated refridgeration controller
    def __init__(self):
        self.controller_id = config.CONTROLLER_ID
        self._current_temperature = config.DEFROST_TEMP
        database.initialise_database()
        self._executed_command_ids = (
            database.get_executed_command_ids()
        )
        self._execution_lock = Lock()
    #Returns the current temperature of the simulated refridgeration controller
    @property
    def current_temperature(self):
        return self._current_temperature
    #Executes a signed command and records failed attempts in the audit log
    def execute_command(self, message, signature, authenticated_user):
        """Execute a signed command and audit rejected attempts."""

        try:
            return self._execute_command(
                message,
                signature,
                authenticated_user
            )

        except Exception as error:

            username = (
                authenticated_user
                if isinstance(authenticated_user, str)
                and authenticated_user.strip()
                else None
            )

            if isinstance(error, PermissionError):
                reason = "Command authorisation rejected"

            elif isinstance(error, ValueError):
                allowed_reasons = {
                    "Invalid command signature",
                    "Replay attack detected",
                    "Command has expired",
                    "Command timestamp is in the future",
                    "Controller identifier mismatch",
                    "Unsupported controller action",
                    "Unsafe controller temperature"
                }

                reason = (
                    str(error)
                    if str(error) in allowed_reasons
                    else "Invalid command data"
                )

            elif isinstance(error, sqlite3.Error):
                reason = "Database operation failed"

            else:
                reason = "Command execution failed"

            try:
                database.record_audit_event(
                    "COMMAND_EXECUTION",
                    username,
                    "FAILURE",
                    reason
                )

            except sqlite3.Error:
                # Preserve the original execution failure.
                pass

            raise
    #verifies and authorises commands before safely updating the temperature
    def _execute_command(self, message, signature, authenticated_user):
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

            if not database.record_executed_command(command):
                raise ValueError("Replay attack detected")

            self._executed_command_ids.add(command_id)

            self._current_temperature = temperature

            return self._current_temperature
