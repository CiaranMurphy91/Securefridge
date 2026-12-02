#Acts as the main entry pint for SecureFridge and manages
#The application window, user session and screen navigation
import customtkinter as ctk
import config
import database
import sqlite3
from gui.login import LoginFrame
from gui.dashboard import DashboardFrame
from controller import RefrigerationController
class SecurefridgeApp(ctk.CTk):
    #Initialises the application window, controller and login interface
    def __init__(self):
        super().__init__()
        self.title(f"{config.APP_NAME} v{config.APP_VERSION}")
        self.geometry(f"{config.WINDOW_WIDTH}x{config.WINDOW_HEIGHT}")
        self.minsize(800,600)
        self.configure(fg_color=config.BACKGROUND)
        self.authenticated_user = None
        self.controller = RefrigerationController()
        self.create_widgets()
    #Creates and displays the main login screen widgets
    def create_widgets(self):
        self.heading = ctk.CTkLabel(self, text=config.APP_NAME, font=("Arial", 42, "bold"), text_color=config.PRIMARY)
        self.heading.pack(pady=(70,10))
        self.subtitle = ctk.CTkLabel(self,
            text="Secure Refrigeration Management System",
            font = ("Arial", 20),
            text_color=config.MUTED_TEXT
        )
        self.subtitle.pack(pady=(0,40))
        self.login_frame = LoginFrame(
            self,
            on_login_success=self.show_dashboard
            )
        self.login_frame.pack(pady=20)
        self.footer=ctk.CTkLabel(
            self,
            text=f"Version {config.APP_VERSION}",
            font= ("Arial",12), 
            text_color=config.MUTED_TEXT
            )
        self.footer.pack(side="bottom",pady=25)
        # Returns the authenticated engineer or raises an error if no valid session exists
    def get_authenticated_user(self):
        if(
            not isinstance(self.authenticated_user, str)
            or not self.authenticated_user.strip()
        ):
            raise PermissionError(
                "No authenticated engineer session."
        )
        return self.authenticated_user
    #Establishes the authenticated session and displays the engineer dashboard.
    def show_dashboard(self, username):
        if not isinstance(username, str) or not username.strip():
            raise PermissionError("No authenticated engineer session")
        self.authenticated_user = username
        session_user = self.get_authenticated_user()
        self.heading.destroy()
        self.subtitle.destroy()
        self.login_frame.destroy()
        self.footer.destroy()
        self.dashboard_frame = DashboardFrame(
            self,
            authenticated=True,
            username=session_user,
            session_provider=self.get_authenticated_user,
            on_logout=self.logout,
            controller=self.controller
        )
        self.dashboard_frame.pack(
            fill="both",
            expand=True
        )
        #Terminates the user session, clears the dashboard and records the logout event.
    def logout(self):
        previous_user = self.authenticated_user
        self.authenticated_user = None
        dashboard=getattr(self,"dashboard_frame",None)
        if dashboard is None:
            return
        dashboard.clear_session()
        dashboard.destroy()
        self.dashboard_frame = None
        self.create_widgets()

        if isinstance(previous_user, str) and previous_user.strip():
            try:
                database.record_audit_event(
                    "LOGOUT",
                    previous_user,
                    "SUCCESS",
                    "Engineer session terminated"
                )

            except sqlite3.Error:
                self.login_frame.status_label.configure(
                    text="Logged out - audit storage unavailable",
                    text_color=config.WARNING
                )
                #Starts the secure fridge application
if __name__ == "__main__":
     ctk.set_appearance_mode("dark")
     app = SecurefridgeApp()
     app.mainloop()