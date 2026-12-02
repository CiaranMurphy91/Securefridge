#Contains automated security regression tests for authentication
#Digital signatures, command validation, replay prevention
#audit logging and database integrity
import sqlite3
import unittest

from datetime import datetime, timezone, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

import config
import database
import security.signing as signing

from controller import RefrigerationController
from security.commands import create_command, sign_command


class SecurityRegressionTests(unittest.TestCase):

    USERNAME = "test-engineer"
    PASSWORD = "Temporary-Test-Password-2026!"
    PASSPHRASE = "Temporary-Test-Passphrase-2026!"
    # Generates and validates a temporary RSA key pair for the security tests.
    @classmethod
    def setUpClass(cls):
        cls.key_directory = TemporaryDirectory()
        cls.addClassCleanup(cls.key_directory.cleanup)

        key_dir = Path(cls.key_directory.name)

        key_patch = patch.multiple(
            signing,
            KEY_DIR=key_dir,
            PRIVATE_KEY_PATH=key_dir / "private_key.pem",
            PUBLIC_KEY_PATH=key_dir / "public_key.pem"
        )

        key_patch.start()
        cls.addClassCleanup(key_patch.stop)

        if not signing.generate_key_pair(cls.PASSPHRASE):
            raise RuntimeError("Temporary key generation failed")

        if not signing.validate_key_pair(cls.PASSPHRASE):
            raise RuntimeError("Temporary key validation failed")
    #Creates on isolated test database and controller before each test.
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        root = Path(directory.name)

        database_patch = patch.multiple(
            database,
            DATA_DIR=root,
            DB_PATH=root / "test.db"
        )

        database_patch.start()
        self.addCleanup(database_patch.stop)

        database.initialise_database()

        self.controller = RefrigerationController()
    #Generates a signed test command with configurable temperature, engineer and timestamp.
    def signed_command(self, temperature=3.5,
                       engineer=None, offset=0):

        command = create_command(
            engineer or self.USERNAME,
            temperature
        )

        command["timestamp"] = (
            datetime.now(timezone.utc)
            + timedelta(seconds=offset)
        ).isoformat()

        return sign_command(command, self.PASSPHRASE)
#Checks that a rejected command leaves the controller unchanged and records an audit failure
    def assert_rejected(self, message, signature,
                        exception, reason, user=None):

        temperature = self.controller.current_temperature
        history = database.get_executed_command_ids()

        with self.assertRaisesRegex(exception, reason):
            self.controller.execute_command(
                message,
                signature,
                self.USERNAME if user is None else user
            )

        self.assertEqual(
            self.controller.current_temperature,
            temperature
        )

        self.assertEqual(
            database.get_executed_command_ids(),
            history
        )

        self.assertEqual(
            database.get_audit_events(1)[0]["outcome"],
            "FAILURE"
        )
    #Tests that the database is created with empty audit and command history tables
    def test_01_database_initialisation(self):
        self.assertTrue(database.DB_PATH.exists())
        self.assertEqual(database.get_audit_events(), [])
        self.assertEqual(
            database.get_executed_command_ids(), set()
        )
    #Tests that a new user sccount can be created successfulyl
    def test_02_user_creation(self):
        self.assertTrue(
            database.create_user(
                self.USERNAME, self.PASSWORD
            )
        )
    #Tests that authentication succeds when the correct password is supplied
    def test_03_correct_password(self):
        database.create_user(self.USERNAME, self.PASSWORD)

        self.assertTrue(
            database.authenticate_user(
                self.USERNAME, self.PASSWORD
            )
        )
    #Tests that authentication fails when an incorrect password is supplied
    def test_04_incorrect_password(self):
        database.create_user(self.USERNAME, self.PASSWORD)

        self.assertFalse(
            database.authenticate_user(
                self.USERNAME, "incorrect"
            )
        )
    #Tests that duplicate usernames cannot be registered
    def test_05_duplicate_user(self):
        database.create_user(self.USERNAME, self.PASSWORD)

        self.assertFalse(
            database.create_user(
                self.USERNAME, self.PASSWORD
            )
        )
    #Tests  that authentication fails for an unregistered user
    def test_06_unknown_user(self):
        self.assertFalse(
            database.authenticate_user(
                "unknown", self.PASSWORD
            )
        )
    #Tests that an SQL injection attempt cannot bypass user authentication
    def test_07_sql_injection(self):
        database.create_user(self.USERNAME, self.PASSWORD)

        self.assertFalse(
            database.authenticate_user(
                "' OR 1=1 --", self.PASSWORD
            )
        )
    #Tests that a genuine digital signature is verified successfully
    def test_08_genuine_signature(self):
        message, signature = self.signed_command()

        self.assertTrue(
            signing.verify_message(message, signature)
        )
    # Tests that modigying a signed message causes signature verification to fail
    def test_09_modified_message(self):
        message, signature = self.signed_command()

        self.assertFalse(
            signing.verify_message(
                message + " ", signature
            )
        )
    # Tests that a modified digital signature is rejected
    def test_10_modified_signature(self):
        message, signature = self.signed_command()

        modified = (
            bytes([signature[0] ^ 1]) + signature[1:]
        )

        self.assertFalse(
            signing.verify_message(message, modified)
        )
# Tests that command signing fails when an incorrect private key passphrase is supplied.
    def test_11_wrong_passphrase(self):
        command = create_command(self.USERNAME, 3.5)

        with self.assertRaises((ValueError, TypeError)):
            sign_command(command, "incorrect-passphrase")
    #Tests  that a valid signed command successfully updates the controller temperature
    def test_12_valid_execution(self):
        message, signature = self.signed_command()

        self.assertEqual(
            self.controller.execute_command(
                message, signature, self.USERNAME
            ),
            3.5
        )

        self.assertEqual(
            self.controller.current_temperature, 3.5
        )
    #Tests that thecomtroller rejects a command that has been modified after signing
    def test_13_tampered_execution(self):
        message, signature = self.signed_command()

        self.assert_rejected(
            message + " ",
            signature,
            ValueError,
            "Invalid command signature"
        )
    #Tests that the controller rejects commands containin invalid sigital singatures
    def test_14_invalid_signature_execution(self):
        message, signature = self.signed_command()

        self.assert_rejected(
            message,
            b"invalid-signature",
            ValueError,
            "Invalid command signature"
        )
    #Tests that commands exceding the permitted age are rejected
    def test_15_expired_command(self):
        message, signature = self.signed_command(
            offset=-config.COMMAND_MAX_AGE_SECONDS - 60
        )

        self.assert_rejected(
            message, signature,
            ValueError, "Command has expired"
        )
    #Tests that commands with timestamps beyond the permitted future tolerance are rejected.
    def test_16_future_command(self):
        message, signature = self.signed_command(
            offset=config.COMMAND_FUTURE_TOLERANCE_SECONDS + 60
        )

        self.assert_rejected(
            message, signature,
            ValueError, "Command timestamp is in the future"
        )
    # Tests that comands belonging to a different engineer are rejected
    def test_17_engineer_mismatch(self):
        message, signature = self.signed_command(
            engineer="different-engineer"
        )

        self.assert_rejected(
            message, signature,
            PermissionError, "Command engineer mismatch"
        )
    # Tests that commands cannot be executed without an authenticated engineer.
    def test_18_missing_authentication(self):
        message, signature = self.signed_command()

        self.assert_rejected(
            message, signature,
            PermissionError, "Authentication required",
            user=""
        )
    #Tests that a perviousl executed commad cannot be executed again
    def test_19_replay_prevention(self):
        message, signature = self.signed_command()

        self.controller.execute_command(
            message, signature, self.USERNAME
        )

        self.assert_rejected(
            message, signature,
            ValueError, "Replay attack detected"
        )
    #Tests that replay protection remains effective after controller is recreated
    def test_20_persistent_replay(self):
        message, signature = self.signed_command()

        self.controller.execute_command(
            message, signature, self.USERNAME
        )

        self.controller = RefrigerationController()

        self.assert_rejected(
            message, signature,
            ValueError, "Replay attack detected"
        )
    #Tests that simulation attempts to execute the same command result in only one succedsful execution
    def test_21_concurrent_replay(self):
        message, signature = self.signed_command()

        controllers = [
            RefrigerationController()
            for _ in range(10)
        ]
        # Attempts command exception and reports whether it succeeds or is rejected as a replay attack
        def execute(instance):
            try:
                instance.execute_command(
                    message, signature, self.USERNAME
                )
                return "SUCCESS"

            except ValueError as error:
                if str(error) == "Replay attack detected":
                    return "REJECTED"
                raise

        with ThreadPoolExecutor(max_workers=10) as pool:
            outcomes = list(pool.map(execute, controllers))

        self.assertEqual(outcomes.count("SUCCESS"), 1)
        self.assertEqual(outcomes.count("REJECTED"), 9)

        self.assertEqual(
            len(database.get_executed_command_ids()), 1
        )

        events = database.get_audit_events()

        self.assertEqual(
            sum(e["outcome"] == "SUCCESS" for e in events),
            1
        )

        self.assertEqual(
            sum(e["outcome"] == "FAILURE" for e in events),
            9
        )
    #Tests that unsafe temperature and invalid temperature data types are rejected
    def test_22_temperature_limits(self):
        for temperature in (-0.01, 5.01, True, "3.5"):

            with self.subTest(temperature=temperature):

                command = create_command(
                    self.USERNAME, temperature
                )

                with self.assertRaises((ValueError, TypeError)):
                    sign_command(command, self.PASSPHRASE)
#Tests that the minmum and maximm permitted temperature are accepted
    def test_23_valid_temperature_boundaries(self):
        for temperature in (
            config.MIN_TEMP, config.MAX_TEMP
        ):

            with self.subTest(temperature=temperature):

                message, signature = self.signed_command(
                    temperature
                )

                self.assertEqual(
                    self.controller.execute_command(
                        message, signature, self.USERNAME
                    ),
                    temperature
                )
    #Tests that succesfil command execution creates the correct sudit event
    def test_24_successful_execution_audit(self):
        message, signature = self.signed_command()

        self.controller.execute_command(
            message, signature, self.USERNAME
        )

        events = database.get_audit_events()

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["outcome"], "SUCCESS")
        self.assertEqual(
            events[0]["event_type"], "COMMAND_EXECUTION"
        )
        self.assertEqual(
            events[0]["username"], self.USERNAME
        )
    # Tests that command execution is blocked when a database operation fails
    def test_25_database_failure_blocks_execution(self):
        message, signature = self.signed_command()

        with patch.object(
            database,
            "record_executed_command",
            side_effect=sqlite3.OperationalError(
                "Test database failure"
            )
        ):

            self.assert_rejected(
                message, signature,
                sqlite3.OperationalError,
                "Test database failure"
            )
    #Tests that command records are tolled back when audit storage fails
    def test_26_audit_transaction_rollback(self):
        message, signature = self.signed_command()

        connection = database.get_connection()

        try:
            connection.execute("""
                CREATE TRIGGER reject_audit
                BEFORE INSERT ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Test audit failure');
                END
            """)

            connection.commit()

        finally:
            connection.close()

        with self.assertRaises(sqlite3.IntegrityError):
            self.controller.execute_command(
                message, signature, self.USERNAME
            )

        self.assertEqual(
            database.get_executed_command_ids(), set()
        )

        self.assertEqual(database.get_audit_events(), [])

        self.assertEqual(
            self.controller.current_temperature,
            config.DEFROST_TEMP
        )
    #Tests that audit retrieval returns the requested numbre of recent events in the correct order
    def test_27_audit_retrieval_limit(self):
        for index in range(25):

            database.record_audit_event(
                "TEST_EVENT",
                self.USERNAME,
                "SUCCESS",
                f"Event {index}"
            )

        events = database.get_audit_events(20)

        self.assertEqual(len(events), 20)
        self.assertEqual(events[0]["details"], "Event 24")
        self.assertEqual(events[-1]["details"], "Event 5")
    #Tests that invalid audit retrival limits are rejected
    def test_28_invalid_audit_limits(self):
        for limit in (0, -1, 1001, None, True, "20"):

            with self.subTest(limit=limit):

                with self.assertRaises(ValueError):
                    database.get_audit_events(limit)
    #Tests that passwords, pasphrases,signed messages and signatures are excluded from audit logs
    def test_29_sensitive_data_excluded(self):
        message, signature = self.signed_command()

        self.controller.execute_command(
            message, signature, self.USERNAME
        )

        audit = repr(database.get_audit_events())

        self.assertNotIn(self.PASSWORD, audit)
        self.assertNotIn(self.PASSPHRASE, audit)
        self.assertNotIn(message, audit)
        self.assertNotIn(signature.hex(), audit)
    #Tests the structural integrity of the SQLite database
    def test_30_database_integrity(self):
        connection = database.get_connection()

        try:
            result = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()

            self.assertEqual(result[0], "ok")

        finally:
            connection.close()

# Runs the automated security tests when this file is executed directly.
if __name__ == "__main__":
    unittest.main(verbosity=2)
