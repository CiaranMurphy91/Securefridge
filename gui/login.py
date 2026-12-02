#Provides the engineer login interface, handles user
#auhentication and records login attempts in the audit log
import customtkinter as ctk
import config
import database
import sqlite3
from database import authenticate_user
class LoginFrame(ctk.CTkFrame):
    #Initialises the login frame and stores the successsful login callback.
    def __init__(self, master, on_login_success=None):
        super().__init__(
            master,
            width = 500,
            height = 390,
            corner_radius = 20,
            fg_color=config.PANEL,
            border_width=1,
            border_color=config.BORDER
        )
        self.on_login_success = on_login_success
        self.pack_propagate(False)
        self.create_widgets()
    #Creates thhe username and password fields, login button and status label
    def create_widgets(self):
        self.heading = ctk.CTkLabel(
            self,
            text="Engineer Login",
            font = ("Arial", 26, "bold"),
            text_color = config.TEXT
        )
        self.heading.pack(pady=(25,5))
        self.subtitle = ctk.CTkLabel(
            self,
            text="Authorised personnel only",
            font=("Arial",14),
            text_color=config.MUTED_TEXT
        )
        self.subtitle.pack(pady=(0,20))
        self.username_entry = ctk.CTkEntry(
            self,
            placeholder_text="Username",
            width=340,
            height=45,
            fg_color=config.BACKGROUND,
            border_color=config.BORDER,
            text_color=config.TEXT
        )
        self.username_entry.pack(pady=8)
        self.password_entry=ctk.CTkEntry(
            self,
            placeholder_text="Password",
            show="*",
            width=340,
            height=45,
            fg_color=config.BACKGROUND,
            border_color=config.BORDER,
            text_color=config.TEXT
        )
        self.password_entry.pack(pady=8)
        self.login_button = ctk.CTkButton(
            self,
            text="Secure Login",
            width = 340,
            height = 45,
            corner_radius=10,
            font = ("Arial", 16, "bold"),
            fg_color=config.PRIMARY,
            hover_color=config.PRIMARY_HOVER,
            text_color=config.BACKGROUND,
            command=self.handle_login
        )
        self.login_button.pack(pady=20)
        self.status_label= ctk.CTkLabel(
            self,
            text="Restricted system access",
            font = ("Arial",13),
            text_color = config.MUTED_TEXT
        )
        self.status_label.pack(pady=5)
        #Validates login credials, records the authentication result and opens the dashboard on success
    def handle_login(self):
        username=self.username_entry.get().strip()
        password=self.password_entry.get()
        if not username or not password:
            self.status_label.configure(
                text="Please enter your username and password",
                text_color=config.DANGER
            )
            return
        try:
            authenticated = authenticate_user(username, password)

            database.record_audit_event(
                "LOGIN",
                username,
                "SUCCESS" if authenticated else "FAILURE",
                "Authentication successful"
                if authenticated
                else "Authentication rejected"
            )

        except sqlite3.Error:
            self.status_label.configure(
                text="Authentication service unavailable",
                text_color=config.DANGER
            )
            return

        finally:
            self.password_entry.delete(0, "end")
        if authenticated:
            self.status_label.configure(
                text="Authentication successful.",
                text_color=config.SUCCESS
            )
            if self.on_login_success is not None:
                self.on_login_success(username)
        else:
            self.status_label.configure(
                text="Invalid Username or Password.",
                text_color=config.DANGER
            )

    
        