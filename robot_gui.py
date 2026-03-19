import tkinter as tk
from tkinter import messagebox
import rsa_md5  
import requests

CLOUD_URL = "https://robot-cloud-server-x5i2.onrender.com"

class CloudRoboticsGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Mô phỏng Bảo mật Robot Đám mây (RSA + MD5)")
        self.root.geometry("500x550")

        self.robot_pub = None
        self.robot_priv = None
        self.cloud_pub = None
        self.encrypted_msg = None
        self.signature = None

        # --- GIAO DIỆN ---
        tk.Button(root, text="1. Generate two sets of key pairs", command=self.generate_keys, width=30, bg="lightblue").pack(pady=10)

        tk.Label(root, text="Input message:").pack()
        self.msg_entry = tk.Entry(root, width=50)
        self.msg_entry.insert(0, "Bring me the insulin on the table.")
        self.msg_entry.pack(pady=5)

        tk.Button(root, text="2. Encrypt (Mã hóa)", command=self.encrypt_message, width=30).pack(pady=5)
        tk.Button(root, text="3. Generate digital signature (Tạo chữ ký)", command=self.generate_signature, width=30).pack(pady=5)
        
        # Mô phỏng can thiệp dữ liệu
        self.tamper_var = tk.IntVar()
        tk.Checkbutton(root, text="Giả lập kẻ gian sửa đổi thông điệp trên đường truyền", variable=self.tamper_var, fg="red").pack(pady=5)

        tk.Button(root, text="4. Send to Cloud (Gửi lên Đám mây)", command=self.send_to_cloud, width=30, bg="lightgreen").pack(pady=15)

        tk.Label(root, text="--- KẾT QUẢ TỪ CLOUD ---", font=("Arial", 10, "bold")).pack(pady=10)
        
        self.lbl_decrypt = tk.Label(root, text="Decrypted Message: (chưa có)")
        self.lbl_decrypt.pack(pady=5)
        
        self.lbl_verify = tk.Label(root, text="Signature Verified: (chưa có)")
        self.lbl_verify.pack(pady=5)

    def generate_keys(self):
        # 1. Tạo khóa của Robot bằng thuật toán tự viết (Chọn p=17, q=19)
        self.robot_pub, self.robot_priv = rsa_md5.generate_rsa_keys(17, 19)
        
        # 2. Lấy khóa công khai của Cloud thông qua API
        try:
            response = requests.get(f"{CLOUD_URL}/get_cloud_pubkey")
            data = response.json()
            # Khóa bây giờ là một list [e, n], ta chuyển về tuple (e, n)
            self.cloud_pub = tuple(data['cloud_pubkey'])
            messagebox.showinfo("Thành công", "Đã tạo khóa Robot và lấy Khóa công khai từ Cloud!")
        except Exception as e:
            messagebox.showerror("Lỗi kết nối", f"Không thể kết nối đến Cloud: {e}")

    def encrypt_message(self):
        if not self.cloud_pub:
            messagebox.showwarning("Cảnh báo", "Hãy tạo/lấy khóa trước!")
            return
            
        msg = self.msg_entry.get()
        # Dùng hàm rsa_encrypt tự viết (trả về chuỗi Hex)
        self.encrypted_msg = rsa_md5.rsa_encrypt(msg, self.cloud_pub)
        messagebox.showinfo("Thành công", "Đã mã hóa thông điệp bằng Khóa công khai của Cloud.")

    def generate_signature(self):
        if not self.robot_priv:
            messagebox.showwarning("Cảnh báo", "Hãy tạo khóa trước!")
            return
            
        msg = self.msg_entry.get()
        # Dùng hàm rsa_sign_md5 tự viết (trả về chuỗi Hex)
        self.signature = rsa_md5.rsa_sign_md5(msg, self.robot_priv)
        messagebox.showinfo("Thành công", "Đã tạo chữ ký số bằng Khóa riêng của Robot (MD5).")

    def send_to_cloud(self):
        if not self.encrypted_msg or not self.signature:
            messagebox.showwarning("Cảnh báo", "Hãy mã hóa và tạo chữ ký trước khi gửi!")
            return

        payload_msg = self.encrypted_msg
        
        # Giả lập can thiệp: Thay đổi ký tự cuối cùng của chuỗi Hex
        if self.tamper_var.get() == 1:
            payload_msg = payload_msg[:-1] + ('0' if payload_msg[-1] != '0' else '1')

        # Đóng gói dữ liệu (Không cần base64 nữa vì dữ liệu đã là chuỗi Hex an toàn)
        payload = {
            'encrypted_msg': payload_msg,
            'signature': self.signature,
            'robot_pubkey': self.robot_pub  # Truyền đi mảng [e, n]
        }

        try:
            response = requests.post(f"{CLOUD_URL}/cloud_process", json=payload)
            result = response.json()

            if result['status'] == 'success':
                self.lbl_decrypt.config(text=f"Decrypted Message: {result['decrypted_message']}", fg="black")
                self.lbl_verify.config(text=f"Signature Verified: {result['verification']}", fg="green" if result['verification'] == 'Yes' else "red")
            else:
                self.lbl_decrypt.config(text="Decrypted Message: data error", fg="red")
                self.lbl_verify.config(text=f"Signature Verified: {result['verification']}", fg="red")
                
        except Exception as e:
            messagebox.showerror("Lỗi", f"Lỗi giao tiếp với Cloud: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = CloudRoboticsGUI(root)
    root.mainloop()