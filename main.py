import customtkinter as ctk
import config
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
        self.main_panel = ctk.CTkFrame(self, width=500, height=250, corner_radius=20, fg_color=config.PANEL,border_width=1, border_color=config.BORDER)
        self.main_panel.pack(pady=20)
        self.main_panel.pack_propagate(False)
        self.status_label = ctk.CTkLabel(self.main_panel, text="System Started", font =("Arial",24, "bold"),text_color=config.SUCCESS)
        self.status_label.pack(pady=(50,25))
        self.test_button = ctk.CTkButton(self.main_panel, text = "Test Application", width=300,height = 50, corner_radius = 10, font = ("Arial", 16,"bold"), fg_color=config.PRIMARY, hover_color=config.PRIMARY_HOVER,text_color=config.BACKGROUND, command=self.test_application) 
        self.test_button.pack(pady=10)
        self.footer=ctk.CTkLabel(
            self,
            text="Version 1.0", 
            font= ("Arial",12), 
            text_color=config.MUTED_TEXT
            )
        self.footer.pack(side="bottom",pady=25)
    def test_application(self):
        self.status_label.configure(
            text="GUI TestSuccessful", 
            text_color=config.SUCCESS
            )
if __name__ == "__main__":
     ctk.set_appearance_mode("dark")
     app = SecurefridgeApp()
     app.mainloop()