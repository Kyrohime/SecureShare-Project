import os
import uuid
import sqlite3
import datetime
import bcrypt
import time
from flask import Flask, request, jsonify, send_file, render_template_string
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100 МБ лимит
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ENCRYPTION_KEY = Fernet.generate_key()
cipher_suite = Fernet(ENCRYPTION_KEY)

# Хранилище попыток ввода пароля: {ip: [(timestamp, token), ...]}
password_attempts = {}
BLOCK_LIMIT = 5
BLOCK_TIME = 15 * 60  # 15 минут в секундах

def init_db():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS files 
                 (id INTEGER PRIMARY KEY, token TEXT UNIQUE, password_hash TEXT, 
                  created_at TIMESTAMP, ttl_seconds INTEGER, download_limit INTEGER, 
                  download_count INTEGER, file_path TEXT)''')
    conn.commit()
    conn.close()

init_db()

def get_client_ip():
    return request.remote_addr

def is_ip_blocked(ip):
    if ip not in password_attempts:
        return False
    attempts = password_attempts[ip]
    # Удаляем старые попытки (старше 15 минут)
    now = time.time()
    password_attempts[ip] = [(ts, tok) for ts, tok in attempts if now - ts < BLOCK_TIME]
    return len(password_attempts[ip]) >= BLOCK_LIMIT

def record_failed_attempt(ip, token):
    if ip not in password_attempts:
        password_attempts[ip] = []
    password_attempts[ip].append((time.time(), token))

UPLOAD_HTML = '''
<!DOCTYPE html>
<html>
<head><title>SecureShare Upload</title></head>
<body>
    <h2>Загрузить файл</h2>
    <form action="/upload" method="post" enctype="multipart/form-data">
        <input type="file" name="file" required><br><br>
        Пароль (необязательно): <input type="password" name="password"><br><br>
        Срок жизни (секунд): <input type="number" name="ttl" value="3600" required><br><br>
        Лимит скачиваний: <input type="number" name="limit" value="5" required><br><br>
        <button type="submit">Создать ссылку</button>
    </form>
</body>
</html>
'''

PASSWORD_HTML = '''
<!DOCTYPE html>
<html>
<head><title>Введите пароль</title></head>
<body>
    <h2>Файл защищен паролем</h2>
    <form action="/d/{{ token }}" method="post">
        <input type="password" name="password" required>
        <button type="submit">Скачать</button>
    </form>
    {% if error %}<p style="color:red;">{{ error }}</p>{% endif %}
    {% if blocked %}<p style="color:red; font-weight:bold;">{{ blocked }}</p>{% endif %}
</body>
</html>
'''

@app.route('/')
def index():
    return UPLOAD_HTML

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({"error": "Файл не выбран"}), 400
    
    file = request.files['file']
    password = request.form.get('password')
    ttl = int(request.form.get('ttl', 3600))
    limit = int(request.form.get('limit', 5))
    
    if file.filename == '':
        return jsonify({"error": "Пустое имя файла"}), 400

    token = str(uuid.uuid4())
    
    password_hash = None
    if password:
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    
    filename = secure_filename(file.filename)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{token}_{filename}")
    
    file_data = file.read()
    encrypted_data = cipher_suite.encrypt(file_data)
    with open(file_path, 'wb') as f:
        f.write(encrypted_data)
    
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("INSERT INTO files (token, password_hash, created_at, ttl_seconds, download_limit, download_count, file_path) VALUES (?, ?, ?, ?, ?, 0, ?)",
              (token, password_hash, datetime.datetime.now(), ttl, limit, file_path))
    conn.commit()
    conn.close()
    
    return jsonify({
        "message": "Файл успешно загружен!",
        "download_link": f"/d/{token}",
        "ttl_seconds": ttl,
        "download_limit": limit
    })

@app.route('/d/<token>', methods=['GET', 'POST'])
def download_file(token):
    client_ip = get_client_ip()
    
    # Проверка блокировки IP (TC-09)
    if is_ip_blocked(client_ip):
        return render_template_string(PASSWORD_HTML, token=token, error=None, 
                                     blocked="Превышено количество попыток. Попробуйте через 15 минут"), 429
    
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("SELECT * FROM files WHERE token=?", (token,))
    file_record = c.fetchone()
    conn.close()
    
    if not file_record:
        return jsonify({"error": "Файл не найден или срок истек"}), 404
    
    fid, db_token, password_hash, created_at, ttl, limit, count, file_path = file_record
    
    created_dt = datetime.datetime.fromisoformat(created_at)
    if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
        delete_file(fid, file_path)
        return jsonify({"error": "Срок действия ссылки истек"}), 404
        
    if count >= limit:
        delete_file(fid, file_path)
        return jsonify({"error": "Лимит скачиваний исчерпан"}), 404

    if password_hash:
        if request.method == 'GET':
            return render_template_string(PASSWORD_HTML, token=token, error=None, blocked=None)
        elif request.method == 'POST':
            input_password = request.form.get('password').encode('utf-8')
            if not bcrypt.checkpw(input_password, password_hash):
                # Записываем неудачную попытку (TC-05, TC-09)
                record_failed_attempt(client_ip, token)
                if is_ip_blocked(client_ip):
                    return render_template_string(PASSWORD_HTML, token=token, error=None,
                                                 blocked="Превышено количество попыток. Попробуйте через 15 минут"), 429
                return render_template_string(PASSWORD_HTML, token=token, 
                                             error="Неверный пароль!", blocked=None)
    
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("UPDATE files SET download_count = download_count + 1 WHERE id=?", (fid,))
    conn.commit()
    conn.close()
    
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = cipher_suite.decrypt(encrypted_data)
    
    from io import BytesIO
    return send_file(BytesIO(decrypted_data), as_attachment=True, 
                    download_name=os.path.basename(file_path).split('_', 1)[1])

def delete_file(fid, file_path):
    if os.path.exists(file_path):
        os.remove(file_path)
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("DELETE FROM files WHERE id=?", (fid,))
    conn.commit()
    conn.close()

def cleanup_expired_files():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("SELECT id, file_path, created_at, ttl_seconds FROM files")
    records = c.fetchall()
    
    for record in records:
        fid, file_path, created_at, ttl = record
        created_dt = datetime.datetime.fromisoformat(created_at)
        if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
            delete_file(fid, file_path)
    conn.close()

scheduler = BackgroundScheduler()
scheduler.add_job(func=cleanup_expired_files, trigger="interval", minutes=5)
scheduler.start()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
