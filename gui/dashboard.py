#Provides the authenticated engineer dashboard for temperature
#control, command signing, signature verification, tampering
#simulation, command eexecute and security audit history
import customtkinter as ctk
import config
import sqlite3
import database
import math
from security.commands import create_command, sign_command
from cryptography.exceptions import UnsupportedAlgorithm
from security.commands import verify_command
from controller import RefrigerationController
class DashboardFrame(ctk.CTkScrollableFrame):
    #Initialises the dashboard, authenticated session,controller and interface widgets.
    def __init__(self, master, authenticated=False, username=None, session_provider=None, on_logout =None,controller=None):
        if authenticated:
            if not isinstance(username, str) or not username.strip():
                raise ValueError("Authenticated dashboard requires a valid username")
        else:
            username = None
        self._dashboard_bindings = []
        super().__init__(
            master,
            fg_color=config.BACKGROUND,
            corner_radius=0,
            orientation="vertical",
            scrollbar_fg_color=config.BACKGROUND,
            scrollbar_button_color=config.BORDER,
            scrollbar_button_hover_color=config.PRIMARY
        )
        self.authenticated = authenticated
        self.username=username
        self.session_provider = session_provider
        self.on_logout=on_logout
        self.controller=(
            controller if controller is not None
            else RefrigerationController()
        )
        self.current_temperature=self.controller.current_temperature
        self.controller_id= self.controller.controller_id
        self.temperature_var = ctk.StringVar(master=self, value = "")
        self.signed_message = None
        self.command_signature = None
        self.create_widgets()
        self.temperature_trace_id = (self.temperature_var.trace_add("write", self.handle_temperature_change))
    # Registers and tracks GUI event bindings so they canbe removed later
    def bind_all(self, sequence=None, func=None, add=None):
        binding_id = super().bind_all(sequence, func, add)
        if sequence is not None and callable(func) and binding_id:
            self._dashboard_bindings.append(
                (sequence, binding_id)
            )
        return binding_id
    #Creates amd arranges the engineer dashboard interface and control panels
    def create_widgets(self):
        self.title_label = ctk.CTkLabel(
            self,
            text = config.APP_NAME,
            font = ("Segoe UI", 30, "bold"),
            text_color = config.PRIMARY
        )
        self.title_label.pack(pady = (25,5))
        self.subtitle_label = ctk.CTkLabel(
            self,
            text = "Secure Engineer Dashboard",
            font=("Segoe UI", 16),
            text_color=config.PRIMARY
        )
        self.subtitle_label.pack(pady=(0,25))
        self.identity_panel = ctk.CTkFrame(
            self,
            fg_color=config.PANEL,
            corner_radius=12,
            border_width=1,
            border_color=config.BORDER,
        )
        self.identity_panel.pack(
            fill="x",
            padx=30,
            pady=10
        )
        self.identity_title = ctk.CTkLabel(
            self.identity_panel,
            text="Authenticated Engineer",
            font=("Segoe UI", 14),
            text_color=config.MUTED_TEXT
        )
        self.identity_title.pack(pady=(35,5))
        if self.authenticated:
            identity_text = self.username
            identity_color = config.TEXT
        else:
            identity_text = "Not authenticated"
            identity_color = config.WARNING
        self.identity_label = ctk.CTkLabel(
            self.identity_panel,
            text=identity_text,
            font=("Segoe UI", 20, "bold"),
            text_color=identity_color
        )
        self.identity_label.pack(pady=(0,15))
        self.controller_panel = ctk.CTkFrame(
            self,
            fg_color = config.PANEL,
            corner_radius = 12,
            border_width=1,
            border_color= config.BORDER
        )
        self.controller_panel.pack(
            fill = "x",
            padx = 30,
            pady = 10
        )
        self.controller_label = ctk.CTkLabel(
            self.controller_panel,
            text=f"Controller:  {self.controller_id}",
            font=("Segoe UI", 16,"bold"),
            text_color=config.TEXT
        )
        self.controller_label.pack(pady=(20,5))
        self.temperature_label = ctk.CTkLabel(
            self.controller_panel,
            text=f"{self.current_temperature:.1f}\u00B0C",
            font=("Segoe UI", 40, "bold"),
            text_color=config.PRIMARY
        )
        self.temperature_label.pack(pady=5)
        self.setpoint_label = ctk.CTkLabel(
            self.controller_panel,
            text="Current simulated setpoint",
            font=("Segoe UI", 14),
            text_color = config.MUTED_TEXT
        )
        self.setpoint_label.pack(pady=(0, 20))
        self.temperature_panel = ctk.CTkFrame(
            self,
            fg_color = config.PANEL,
            corner_radius = 12,
            border_width=1,
            border_color= config.BORDER
        )
        self.temperature_panel.pack(
            fill="x",
            padx=30,
            pady=10
        )
        self.temperature_title = ctk.CTkLabel(
            self.temperature_panel,
            text="Temperature Control",
            font=("Segoe UI", 18, "bold"),
            text_color=config.TEXT
        )
        self.temperature_title.pack(pady=(15,5))
        self.temperature_input_label = ctk.CTkLabel(
            self.temperature_panel,
            text="Requested temperature (\u00B0C)",
            font=("Segoe UI", 14),
            text_color=config.MUTED_TEXT
        )
        self.temperature_input_label.pack(pady=(5, 5))
        self.temperature_entry = ctk.CTkEntry(
            self.temperature_panel,
            textvariable=self.temperature_var,
            width=220,
            height=35,
            fg_color=config.BACKGROUND,
            border_color=config.BORDER,
            text_color=config.TEXT,
            font = ("Segoe UI", 14)
        )
        self.temperature_entry.pack(pady=5)
        self.temperature_range_label = ctk.CTkLabel(
            self.temperature_panel,
            text=(
                f"Permitted range: {config.MIN_TEMP:.1f}\u00B0C"
                f" - {config.MAX_TEMP:.1f}\u00B0C"
            ),
            font=("Segoe UI", 12),
            text_color=config.MUTED_TEXT
        )
        self.temperature_range_label.pack(pady=5)
        self.validate_temperature_button = ctk.CTkButton(
            self.temperature_panel,
            text="Validate Temperature",
            command=self.handle_temperature_validation,
            width=220,
            height=35,
            fg_color=config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color=config.BACKGROUND,
            font = ("Segoe UI", 14, "bold")
        )
        self.validate_temperature_button.pack(pady=5)
        self.temperature_status_label = ctk.CTkLabel(
            self.temperature_panel,
            text="Awaiting Temperature Input",
            font=("Segoe UI", 13),
            text_color=config.MUTED_TEXT
        )
        self.temperature_status_label.pack(pady=(5, 15))
        if not self.authenticated:
            self.temperature_entry.configure(state="disabled")
            self.validate_temperature_button.configure(state="disabled")
            self.temperature_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
        self.signing_panel = ctk.CTkFrame(
            self,
            fg_color=config.PANEL,
            corner_radius=12,
            border_width=1,
            border_color=config.BORDER
        )
        self.signing_panel.pack(
            fill="x",
            padx=30,
            pady=10
        )
        self.signing_title = ctk.CTkLabel(
            self.signing_panel,
            text="Digital Command Signing",
            font=("Segoe UI", 18, "bold"),
            text_color=config.TEXT
        )
        self.signing_title.pack(pady=(15,5))
        self.passphrase_label = ctk.CTkLabel(
            self.signing_panel,
            text="Private key passphrase",
            font=("Segoe UI", 14),
            text_color=config.MUTED_TEXT
        )
        self.passphrase_label.pack(pady=(5, 5))
        self.passphrase_entry = ctk.CTkEntry(
            self.signing_panel,
            placeholder_text="Enter passphrase",
            show="*",
            width = 220,
            height=35,
            fg_color=config.BACKGROUND,
            border_color=config.BORDER,
            text_color=config.TEXT,
            font=("Segoe UI", 14)
        )
        self.passphrase_entry.pack(pady=5)
        self.sign_command_button = ctk.CTkButton(
            self.signing_panel,
            text="Sign Command",
            command=self.handle_command_signing,
            width=220,
            height = 35,
            fg_color = config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color = config.BACKGROUND,
            font = ("Segoe UI", 14, "bold"),
            state="normal" if self.authenticated else "disabled"
        )
        self.sign_command_button.pack(pady=5)
        self.signing_status_label = ctk.CTkLabel(
            self.signing_panel,
            text="Awaiting command signing",
            font=("Segoe UI", 13),
            text_color=config.MUTED_TEXT
        )
        self.signing_status_label.pack(pady=5)
        self.signing_algorithm_label=ctk.CTkLabel(
            self.signing_panel,
            text="RSA-PSS / SHA-256",
            font=("Segoe UI", 12),
            text_color=config.MUTED_TEXT
        )
        self.signing_algorithm_label.pack(pady=(0,15))
        if not self.authenticated:
            self.passphrase_entry.configure(state="disabled")
            self.signing_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
        self.verification_panel=ctk.CTkFrame(
            self,
            fg_color=config.PANEL,
            corner_radius= 12,
            border_width=1,
            border_color=config.BORDER
        )
        self.verification_panel.pack(
            fill="x",
            padx=30,
            pady=10
        )
        self.verification_title=ctk.CTkLabel(
            self.verification_panel,
            text="Digital Signature Verification",
            font=("segoe UI", 18,"bold"),
            text_color=config.TEXT
        )
        self.verification_title.pack(pady=(15,5))
        self.verify_command_button=ctk.CTkButton(
            self.verification_panel,
            text="verify command",
            command=self.handle_command_verification,
            width=220,
            height=35,
            fg_color=config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color=config.BACKGROUND,
            font=("Segoe UI", 14, "bold"),
            state="normal" if self.authenticated else"disabled"
        )
        self.verify_command_button.pack(pady=5)
        self.tamper_command_button=ctk.CTkButton(
            self.verification_panel,
            text="Simulate Tampering",
            command=self.handle_command_tampering,
            width=220,
            height=35,
            fg_color=config.DANGER,
            hover_color = "#B91C1C",
            text_color=config.TEXT,
            font=("Sugoe UI", 14, "bold"),
            state="normal" if self.authenticated else"disabled"
        )
        self.tamper_command_button.pack(pady=5)

        self.execute_command_button = ctk.CTkButton(
            self.verification_panel,
            text="Execute Signed Command",
            command=self.handle_command_execution,
            width=220,
            height=35,
            fg_color=config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color=config.BACKGROUND,
            font=("Segoe UI", 14, "bold"),
            state="normal" if self.authenticated else "disabled"
        )
        self.execute_command_button.pack(pady=5)

        self.execution_status_label = ctk.CTkLabel(
            self.verification_panel,
            text=(
                "Awaiting command execution"
                if self.authenticated
                else "Authentication required"
            ),
            font=("Segoe UI", 13),
            text_color=(
                config.MUTED_TEXT
                if self.authenticated
                else config.WARNING
            )
        )
        self.execution_status_label.pack(pady=(5, 15))

        self.verification_status_label=ctk.CTkLabel(
            self.verification_panel,
            text="Awaiting signature verification",
            font=("Segoe UI", 13),
            text_color = config.MUTED_TEXT
        )
        self.verification_status_label.pack(pady=(5,15))
        if not self.authenticated:
            self.verification_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
        if self.authenticated:
            status_text = "Security status: Authentication successful"
            status_color = config.SUCCESS
        else:
            status_text = "Security status: Not authenticated"
            status_color = config.WARNING
        self.status_label=ctk.CTkLabel(
            self,
            text=status_text,
            font=("Segoe UI", 13),
            text_color = status_color
        )
        self.status_label.pack(pady=20)
        self.logout_button=ctk.CTkButton(
            self,
            text="Logout",
            command=self.handle_logout,
            width=230,
            height=35,
            fg_color=config.DANGER,
            hover_color="#B91C1C",
            text_color=config.TEXT,
            font=("Segoe UI", 14, "bold"),
            state="normal" if callable(self.on_logout) else "disabled"
        )
        self.logout_button.pack(pady=(0,25))

        self.create_audit_panel()
    #Ensures that a valid authenticated session exists before allowing an operation
    def require_authenticated_session(self):
        if not self.authenticated:
            raise PermissionError("Authenticated session required for this operation")
        if not callable(self.session_provider):
            raise PermissionError("Authentication required")
        username = self.session_provider()
        if not isinstance(username, str) or not username.strip():
            raise PermissionError("Authentication required")
        if username != self.username:
            raise PermissionError("Authenticated session mismatch")
        return username
#Converts the temperature input into a number and checks that it is within safe limits
    def validate_temperature(self, raw_temperature):
        if not isinstance(raw_temperature, str):
            raise TypeError("Temperature input must be a string")
        raw_temperature = raw_temperature.strip()
        if not raw_temperature:
            raise ValueError("Please enter a temperature")
        try:
            temperature = float(raw_temperature)
        except ValueError:
            raise ValueError("Temperature must be a number") from None
        if not math.isfinite(temperature):
            raise ValueError("Temperature must be a finite number")
        if not config.MIN_TEMP <= temperature <= config.MAX_TEMP:
            raise ValueError(
                f"Temperature must be between "
                f"{config.MIN_TEMP:.1f}\u00B0C and "
                f"{config.MAX_TEMP:.1f}\u00B0C."
            )
        return temperature

    #Invalidates ppreviously signed commands when the temperature input chaanges.
    def handle_temperature_change(self, *args):
        """Invalidate signed state and feedback when temperature input changes."""

        self.clear_signed_state()

        try:
            self.require_authenticated_session()

        except PermissionError:
            self.temperature_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.signing_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.verification_status_label.configure(
                text="Authentication required",
                text_color = config.WARNING
            )
            self.execution_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            return

        self.temperature_status_label.configure(
            text="Awaiting temperature validation",
            text_color=config.MUTED_TEXT
        )

        self.signing_status_label.configure(
            text="Awaiting command signing",
            text_color=config.MUTED_TEXT
        )
        #Validates the entered temperature and displays the result to the engineer
    def handle_temperature_validation(self):
        try:
            self.require_authenticated_session()
        except PermissionError:
            self.temperature_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            return
        raw_temperature = self.temperature_entry.get()
        try:
            temperature = self.validate_temperature(raw_temperature)
        except (TypeError, ValueError) as error:
            self.temperature_status_label.configure(
                text=str(error),
                text_color=config.DANGER
            )
            return
        self.temperature_status_label.configure(
            text=f"Valid temperature: {temperature}\u00B0C",
            text_color=config.SUCCESS
        )
    # Clears the stored signed command and signature and sesets the related status labels.
    def clear_signed_state(self):
        """Clear the previously signed command and its digital signature."""
        self.signed_message = None
        self.command_signature = None
        self.verification_status_label.configure(
            text="Awaiting signature verification",
            text_color = config.MUTED_TEXT
        )
        self.execution_status_label.configure(
            text="Awaiting command execution",
            text_color=config.MUTED_TEXT
        )
    # Creates and digitally signs a validated refridgeration command for the authenticated engineer
    def handle_command_signing(self):
        """Validate and digitally sign a refrigeration command."""
        self.clear_signed_state()
        try:
            try:
                engineer = self.require_authenticated_session()
            except PermissionError:
                self.signing_status_label.configure(
                    text="Authentication required",
                    text_color=config.WARNING
                )
                return
            try:
                temperature = self.validate_temperature(
                self.temperature_entry.get()
                )
            except (TypeError, ValueError) as error:
                self.signing_status_label.configure(
                    text=str(error),
                    text_color=config.DANGER
                )
                return
            passphrase = self.passphrase_entry.get()
            if not passphrase:
                self.signing_status_label.configure(
                    text="Please enter the private key passphrase",
                    text_color=config.DANGER
                )
                return
            try:
                command = create_command(
                    engineer,
                    temperature
                )
                message, signature = sign_command(
                    command,
                    passphrase
                )
            except (
                OSError,
                ValueError,
                TypeError,
                UnsupportedAlgorithm
            ):
                self.signing_status_label.configure(
                    text="Command signing failed",
                    text_color=config.DANGER
                )
                return
            self.signed_message = message
            self.command_signature = signature
            self.signing_status_label.configure(
                text="Command signed successfully",
                text_color=config.SUCCESS
            )
        finally:
            entry_state = self.passphrase_entry.cget("state")
            try:
                if entry_state == "disabled":
                    self.passphrase_entry.configure(
                        state="normal"
                    )
                self.passphrase_entry.delete(0, "end")
            finally:
                self.passphrase_entry.configure(state=entry_state)
    ##Verifies the stored command signature and displays the verification result
    def handle_command_verification(self):
        """Verify the retained signed refrigeration command."""

        try:
            self.require_authenticated_session()

        except PermissionError:
            self.signing_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.clear_signed_state()
            self.verification_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            return

        if (
            self.signed_message is None
            or self.command_signature is None
        ):
            self.verification_status_label.configure(
                text="No signed command available",
                text_color=config.WARNING
            )
            return

        try:
            verify_command(
                self.signed_message,
                self.command_signature
            )

        except (
            OSError,
            ValueError,
            TypeError,
            UnsupportedAlgorithm
        ):
            self.clear_signed_state()
            self.signing_status_label.configure(
                text="Signed command rejected",
                text_color=config.DANGER
            )
            self.verification_status_label.configure(
                text="Command verification failed",
                text_color=config.DANGER
            )
            return

        self.verification_status_label.configure(
            text="Command signature verified",
            text_color=config.SUCCESS
        )

# Simulates unauthorised monification of a signed command to demonstrate tamper detection
    def handle_command_tampering(self):
        """Simulate unauthorised modification of a signed command."""

        try:
            self.require_authenticated_session()

        except PermissionError:
            self.clear_signed_state()
            self.signing_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.verification_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            return

        if (
            not isinstance(self.signed_message, str)
            or not self.signed_message
            or not isinstance(self.command_signature, bytes)
            or not self.command_signature
        ):
            self.clear_signed_state()
            self.verification_status_label.configure(
                text="No signed command available",
                text_color=config.WARNING
            )
            return

        self.signed_message += " "
        self.execution_status_label.configure(
            text="Modified command - execution not verified",
            text_color=config.WARNING
        )

        self.signing_status_label.configure(
            text="Signed command modified",
            text_color=config.WARNING
        )

        self.verification_status_label.configure(
            text="Tampering simulated - verify command",
            text_color=config.WARNING
        )
    # Sends the signed command to the controller and updates the displayed temperature on success
    def handle_command_execution(self):
        try:
            engineer =self.require_authenticated_session()
        except PermissionError:
            self.clear_signed_state()
            self.signing_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.verification_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            self.execution_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )
            return
        if(
            self.signed_message is None
            or self.command_signature is None
        ):
            self.execution_status_label.configure(
                text="No signed command available",
                text_color=config.WARNING
            )
            return
        try:
            temperature = self.controller.execute_command(
                self.signed_message,
                self.command_signature,
                engineer
            )
        except PermissionError:
            self.execution_status_label.configure(
                text="Command authorisation failed",
                text_color=config.DANGER
            )
            return
        except ValueError as error:
            if str(error) == "Invalid command signature":
                self.signing_status_label.configure(
                    text="Signed command rejected",
                    text_color=config.DANGER
                )
                self.verification_status_label.configure(
                    text="Command verification failed",
                    text_color=config.DANGER
                )
            self.execution_status_label.configure(
                text=f"Execution rejected: {error}",
                text_color=config.DANGER
            )
            return
        except sqlite3.Error:
            self.execution_status_label.configure(
                text="Execution blocked - database unavailable",
                text_color=config.DANGER
            )
            return
        except(OSError, TypeError, UnsupportedAlgorithm):
            self.execution_status_label.configure(
                text="Command execution failed",
                text_color = config.DANGER
            )
            return
        self.current_temperature= temperature
        self.temperature_label.configure(
            text=f"{temperature:.1f}\u00B0C"
        )
        self.verification_status_label.configure(
            text="Command signature verified",
            text_color=config.SUCCESS
        )
        self.execution_status_label.configure(
            text="Command executed successfully",
            text_color=config.SUCCESS
        )
        #Calls the logout callback to terminate the current engineer session
    def handle_logout(self):
        if callable(self.on_logout):
            self.on_logout()
    #Clears session information and sensitive inputs and disables dashboard control.
    def clear_session(self):
        self.authenticated = False
        self.username = None
        self.session_provider = None
        self.on_logout = None

        self.clear_signed_state()

        self.passphrase_entry.configure(state="normal")
        self.passphrase_entry.delete(0, "end")
        self.passphrase_entry.configure(state="disabled")

        self.temperature_var.set("")

        self.temperature_entry.configure(state="disabled")
        self.validate_temperature_button.configure(state="disabled")
        self.sign_command_button.configure(state="disabled")
        self.verify_command_button.configure(state="disabled")
        self.tamper_command_button.configure(state="disabled")
        self.logout_button.configure(state="disabled")
        self.execute_command_button.configure(state="disabled")
        self.set_audit_history_text("")
        self.refresh_audit_button.configure(state="disabled")
        self.audit_status_label.configure(
            text="Authentication required",
            text_color=config.WARNING
        )
        #Removes event bindings and temperature traces before destroying the dashboard
    def destroy(self):
        trace_id = getattr(self, "temperature_trace_id", None)
        if trace_id is not None:
            self.temperature_var.trace_remove(
                "write",
                trace_id
            )
            self.temperature_trace_id = None
        root = self._root()
        for sequence, binding_id in self._dashboard_bindings:
            root._unbind(
                ("bind", "all", sequence),
                binding_id
            )
        self._dashboard_bindings.clear()
        super().destroy()
    #Creates a read-only  panel for displaying security audit events.
    def create_audit_panel(self):
        """Create a read-only security audit history panel."""

        self.audit_panel = ctk.CTkFrame(
            self,
            fg_color=config.PANEL,
            border_width=1,
            border_color=config.BORDER,
            corner_radius=12
        )

        self.audit_panel.pack(
            fill="x",
            padx=30,
            pady=10
        )

        self.audit_heading = ctk.CTkLabel(
            self.audit_panel,
            text="Security Audit History",
            font=("Segoe UI", 20, "bold"),
            text_color=config.TEXT
        )

        self.audit_heading.pack(pady=(15, 5))

        self.audit_description = ctk.CTkLabel(
            self.audit_panel,
            text="Latest 20 security events - UTC timestamps",
            font=("Segoe UI", 12),
            text_color=config.MUTED_TEXT
        )

        self.audit_description.pack(pady=(0, 10))

        self.audit_history_box = ctk.CTkTextbox(
            self.audit_panel,
            height=220,
            fg_color=config.BACKGROUND,
            text_color=config.TEXT,
            border_width=1,
            border_color=config.BORDER,
            font=("Consolas", 12),
            wrap="word"
        )

        self.audit_history_box.pack(
            fill="x",
            padx=20,
            pady=10
        )

        self.audit_history_box.configure(
            state="disabled"
        )

        self.refresh_audit_button = ctk.CTkButton(
            self.audit_panel,
            text="Refresh Audit History",
            width=220,
            height=35,
            fg_color=config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color=config.BACKGROUND,
            font=("Segoe UI", 14, "bold"),
            command=self.refresh_audit_history,
            state="normal" if self.authenticated else "disabled"
        )

        self.refresh_audit_button.pack(pady=10)

        self.audit_status_label = ctk.CTkLabel(
            self.audit_panel,
            text="Awaiting audit history refresh",
            text_color=config.MUTED_TEXT
        )

        self.audit_status_label.pack(pady=(0, 15))

        self.refresh_audit_history()
#updates the displayed audit history while preventing maual editing

    def set_audit_history_text(self, text):
        """Replace displayed audit history without allowing editing."""

        self.audit_history_box.configure(state="normal")

        try:
            self.audit_history_box.delete("1.0", "end")
            self.audit_history_box.insert("1.0", text)

        finally:
            self.audit_history_box.configure(state="disabled")

#Retrieves and displays the latest 20 security events for an authenticated engineer
    def refresh_audit_history(self):
        """Display recent audit events for an authenticated session."""

        try:
            self.require_authenticated_session()

        except PermissionError:
            self.set_audit_history_text("")

            self.audit_status_label.configure(
                text="Authentication required",
                text_color=config.WARNING
            )

            return

        try:
            events = database.get_audit_events(20)

        except sqlite3.Error:
            self.set_audit_history_text("")

            self.audit_status_label.configure(
                text="Audit history unavailable",
                text_color=config.DANGER
            )

            return

        if not events:
            self.set_audit_history_text(
                "No security events recorded."
            )

        else:
            entries = []

            for event in events:

                username = event["username"] or "Unknown"

                username = (
                    username.replace("\\r", " ")
                    .replace("\\n", " ")
                )

                entry = (
                    f'{event["timestamp"]} | '
                    f'{event["event_type"]} | '
                    f'{event["outcome"]}\\n'
                    f'Engineer: {username}\\n'
                    f'Details: {event["details"]}'
                )

                entries.append(entry)

            self.set_audit_history_text(
                "\\n\\n".join(entries)
            )

        self.audit_status_label.configure(
            text=f"Showing {len(events)} security events",
            text_color=config.SUCCESS
        )
