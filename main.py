import customtkinter as ctk
import config
from gui.login import LoginFrame
class SecurefridgeApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"{config.APP_NAME} v{config.APP_VERSION}")
        self.geometry(f"{config.WINDOW_WIDTH}x{config.WINDOW_HEIGHT}")
        self.minsize(800,600)
        self.configure(fg_color=config.BACKGROUND)
        self.create_widgets()
    def create_widgets(self):
        self.heading = ctk.CTkLabel(self, text="Securefridge", font=("Arial", 42, "bold"), text_color=config.PRIMARY)
        self.heading.pack(pady=(70,10))
        self.subtitle = ctk.CTkLabel(self, text="Secure Refridgeration Management System", font = ("Arial", 20),text_color=config.MUTED_TEXT)
        self.subtitle.pack(pady=(0,40))
        self.login_frame = LoginFrame(self)
        self.login_frame.pack(pady=20)
        self.footer=ctk.CTkLabel(
            self,
            text="Version 2.0", 
            font= ("Arial",12), 
            text_color=config.MUTED_TEXT
            )
        self.footer.pack(side="bottom",pady=25)
if __name__ == "__main__":
     ctk.set_appearance_mode("dark")
     app = SecurefridgeApp()
     app.mainloop()