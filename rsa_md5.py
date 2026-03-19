import math
import hashlib

# ==========================================
# CÁC HÀM TOÁN HỌC RSA & MD5 (Giữ nguyên như cũ)
# ==========================================
def mod_inverse(e, phi):
    for d in range(2, phi):
        if (d * e) % phi == 1:
            return d
    raise ValueError("Lỗi: Không tìm được khóa hợp lệ.")

def generate_rsa_keys(p, q):
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 3
    while math.gcd(e, phi) != 1:
        e += 1
    d = mod_inverse(e, phi)
    return (e, n), (d, n)

def rsa_encrypt(message, public_key):
    if not message: return None
    e, n = public_key
    hex_values = [f"{pow(ord(char), e, n):X}" for char in message]
    return ":".join(hex_values)

def rsa_decrypt(cipher_hex, private_key):
    if not cipher_hex: return None
    d, n = private_key
    hex_list = [h for h in cipher_hex.split(':') if h.strip()]
    try:
        rsa_cipher_decimals = [int(h, 16) for h in hex_list]
    except ValueError:
        return None
    message_recovered = "".join([chr(pow(c_i, d, n)) for c_i in rsa_cipher_decimals])
    return message_recovered

def rsa_sign_md5(message, private_key):
    if not message: return None
    md5_hash = hashlib.md5(message.encode('utf-8')).hexdigest()
    d, n = private_key
    hex_values = [f"{pow(ord(char), d, n):X}" for char in md5_hash]
    return ":".join(hex_values)

def rsa_verify_md5(message, signature_hex, public_key):
    if not signature_hex or not message: return False
    e, n = public_key
    hex_list = [h for h in signature_hex.split(':') if h.strip()]
    hash_recovered = "".join([chr(pow(int(h, 16), e, n)) for h in hex_list])
    expected_hash = hashlib.md5(message.encode('utf-8')).hexdigest()
    return hash_recovered == expected_hash

# ==========================================
# MÔ PHỎNG QUÁ TRÌNH TRUYỀN THEO ĐÚNG SƠ ĐỒ ẢNH
# ==========================================
if __name__ == "__main__":
    print("="*60)
    print(" MÔ PHỎNG SƠ ĐỒ GIAO TIẾP ROBOT A -> CLOUD ")
    print("="*60)
    
    # Khởi tạo khóa
    p, q = 17, 19
    cloud_pub, cloud_priv = generate_rsa_keys(p, q)
    robot_pub, robot_priv = generate_rsa_keys(p, q)
    
    # Thông điệp nguyên gốc ban đầu
    M = "Bring me the insulin on the table."
    print(f"[0] Thông điệp M: '{M}'\n")
    
    # -----------------------------------------------------
    # (a) SENDER: SERVICE ROBOT A
    # -----------------------------------------------------
    print("--- (a) SENDER: SERVICE ROBOT A ---")
    
    # Nhánh 1: Encrypt(RSA) bằng Cloud's public key
    C = rsa_encrypt(M, cloud_pub)
    print(f" -> Khối Encrypt(RSA) sinh ra C : {C[:30]}...")
    
    # Nhánh 2: Hashing(MD5) bằng Service robot A's private key
    H = rsa_sign_md5(M, robot_priv)
    print(f" -> Khối Hashing(MD5) sinh ra H : {H[:30]}...")
    
    # Ghép nối C||H để Transmit (Giả sử dùng '||' làm dấu phân cách)
    transmitted_payload = f"{C}||{H}"
    print(f"\n[+] Khối Transmit gửi đi C||H : {transmitted_payload[:60]}...\n")
    
    # -----------------------------------------------------
    # (b) RECEIVER: CLOUD
    # -----------------------------------------------------
    print("--- (b) RECEIVER: CLOUD ---")
    
    # Cloud nhận gói tin C||H và tiến hành tách ra thành C và H
    received_parts = transmitted_payload.split("||")
    if len(received_parts) == 2:
        received_C = received_parts[0]
        received_H = received_parts[1]
        print(f" -> Đã tách gói tin nhận được thành C và H thành công.")
        
        # Nhánh 1: Decrypt bằng Cloud's private key để lấy lại Plaintext (M)
        Plaintext = rsa_decrypt(received_C, cloud_priv)
        print(f" -> Khối Decrypt tạo ra Plaintext : '{Plaintext}'")
        
        # Nhánh 2: Verify bằng Service robot A's public key kết hợp với Plaintext vừa giải mã
        is_verified = rsa_verify_md5(Plaintext, received_H, robot_pub)
        print(f" -> Khối Verify kiểm tra chữ ký   : {'Hợp lệ (Yes)' if is_verified else 'Từ chối (No)'}")
        
    else:
        print("Lỗi: Gói tin truyền đi bị hỏng cấu trúc C||H.")