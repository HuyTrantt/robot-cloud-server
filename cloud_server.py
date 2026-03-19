from flask import Flask, request, jsonify
import rsa_md5

app = Flask(__name__)

# Khởi tạo cặp khóa của Cloud (Dùng chung số nguyên tố 17, 19)
cloud_pub, cloud_priv = rsa_md5.generate_rsa_keys(17, 19)

@app.route('/get_cloud_pubkey', methods=['GET'])
def get_pubkey():
    # Trả về khóa công khai dưới dạng mảng [e, n]
    return jsonify({'cloud_pubkey': cloud_pub})

@app.route('/cloud_process', methods=['POST'])
def cloud_process():
    data = request.json
    try:
        encrypted_msg_hex = data['encrypted_msg']
        signature_hex = data['signature']
        robot_pub = tuple(data['robot_pubkey']) # Chuyển list [e, n] thành tuple

        # 1. GIẢI MÃ bằng khóa riêng của Cloud
        decrypted_msg = rsa_md5.rsa_decrypt(encrypted_msg_hex, cloud_priv)
        
        # Xử lý nếu bản mã bị kẻ gian làm hỏng (trả về None)
        if decrypted_msg is None:
            return jsonify({'status': 'error', 'message': 'data error', 'verification': 'No'})

        # 2. XÁC MINH bằng khóa công khai của Robot
        is_verified = rsa_md5.rsa_verify_md5(decrypted_msg, signature_hex, robot_pub)
        verify_status = "Yes" if is_verified else "No"

        return jsonify({
            'status': 'success',
            'decrypted_message': decrypted_msg,
            'verification': verify_status
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': 'data error', 'verification': 'No'})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)