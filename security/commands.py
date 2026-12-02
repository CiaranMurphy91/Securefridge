#Handles the creation,serialisation, validation, signing
#and verification of refridgeration control commands
import json
from datetime import datetime, timezone, timedelta
from uuid import uuid4, UUID
from security.signing import sign_message, verify_message
#Creates a refridgeration command with unique ID, engineer identity and UTC timestamp
def create_command(engineer, temperature):
    command = {
        "command_id": str(uuid4()),
        "controller_id": "FR-001",
        "engineer": engineer,
        "action": "SET_TEMPERATURE",
        "temperature": temperature,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    return command
# Converts a comand dictionary into a consistent JSON format for digital signing.
def serialise_command(command):
    if not isinstance(command, dict):
        raise TypeError("Command must be a dictionary.")
    return json.dumps(
        command,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    )
#Validates the command structure, field types, temperature, UUID and timestamp
def validate_command(command):
    if not isinstance(command,dict):
        raise TypeError("Command must be a dictionary.")
    required_fields = {
        "command_id",
        "controller_id",
        "engineer",
        "action",
        "temperature",
        "timestamp"
    }
    if set(command.keys()) != required_fields:
        raise ValueError("Command contains missing or unexpected fields.")
    if command["controller_id"] != "FR-001":
        raise ValueError("Invalid controller identifier")
    if command["action"] != "SET_TEMPERATURE":
        raise ValueError("Invalid refridgeration action.")
    engineer = command["engineer"]
    if not isinstance(engineer, str):
        raise TypeError("Engineer must be a string.")
    if not engineer.strip():
        raise ValueError("Engineer cannot be empty")
    temperature = command["temperature"]
    if type(temperature) not in (int, float):
        raise TypeError("Temperature must be a number.")
    if not 0 <= temperature <= 5:
        raise ValueError("Temperature must be between 0 and 5 degrees celsius.")
    command_id = command["command_id"]
    if not isinstance(command_id, str):
        raise TypeError("Command ID must be a string")
    try:
        parsed_uuid = UUID(command_id)
    except ValueError:
        raise ValueError("Invalid command ID format.") from None
    if parsed_uuid.version != 4:
        raise ValueError("Command ID must be a version 4 UUID.")
    if str(parsed_uuid) != command_id:
        raise ValueError("Command ID must use a canonical UUID format")
    timestamp = command["timestamp"]
    if not isinstance(timestamp, str): 
        raise TypeError("Ttimestamp must be a string")
    try:
        parsed_timestamp = datetime.fromisoformat(timestamp)
    except ValueError:
        raise ValueError("Invalid timestamp format.") from None
    if parsed_timestamp.tzinfo is None:
        raise ValueError("Timestamp must include timezone information.")
    if parsed_timestamp.utcoffset() != timedelta(0):
        raise ValueError("Timestamp must use UTC.")
    return True
#Validates and serialises a command before digitally signing it.
def sign_command(command, passphrase):
    validate_command(command)
    message = serialise_command(command)
    signature = sign_message(message, passphrase)
    return message, signature
# Verifies the digital signature and validates the contents and format of the command.
def verify_command(message, signature):
    if not verify_message(message,signature):
        raise ValueError("Invalid command signature")
    try:
        command = json.loads(message)
    except json.JSONDecodeError:
        raise ValueError("Invalid command JSON.") from None
    validate_command(command)
    if serialise_command(command) != message:
        raise ValueError("Command must use canonical JSON format.")
    return command
    