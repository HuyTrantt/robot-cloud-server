from flask import Flask, request, jsonify
import rsa_md5
import base64

app = Flask(__name__)

# Khởi tạo cặp khóa của Cloud khi Server khởi động
cloud_pub, cloud_priv = rsa.newkeys(512)

@app.route('/get_cloud_pubkey', methods=['GET'])
def get_pubkey():
    # Cấp phát Khóa công khai của Cloud cho Robot
    return jsonify({'cloud_pubkey': cloud_pub.save_pkcs1().decode('utf-8')})

@app.route('/cloud_process', methods=['POST'])
def cloud_process():
    data = request.json
    try:
        # Nhận các thành phần từ Robot gửi lên
        encrypted_msg_b64 = data['encrypted_msg']
        signature_b64 = data['signature']
        robot_pubkey_str = data['robot_pubkey']

        # Chuyển đổi lại định dạng bytes và cấu trúc khóa
        encrypted_msg = base64.b64decode(encrypted_msg_b64)
        signature = base64.b64decode(signature_b64)
        robot_pub = rsa.PublicKey.load_pkcs1(robot_pubkey_str.encode('utf-8'))

        # 1. GIẢI MÃ (Decrypt) bằng khóa riêng của Cloud
        decrypted_bytes = rsa.decrypt(encrypted_msg, cloud_priv)
        decrypted_msg = decrypted_bytes.decode('utf-8')

        # 2. XÁC MINH (Verify) bằng khóa công khai của Robot
        try:
            rsa.verify(decrypted_msg.encode('utf-8'), signature, robot_pub)
            verify_status = "Yes"
        except rsa.VerificationError:
            verify_status = "No"

        return jsonify({
            'status': 'success',
            'decrypted_message': decrypted_msg,
            'verification': verify_status
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': 'Data error or tampering detected', 'verification': 'No'})

if __name__ == '__main__':
    # Chạy server ở cổng 5000
    app.run(host='0.0.0.0', port=5000)