import os
import uuid
import sqlite3
import datetime
import bcrypt
import time
import mimetypes
from flask import Flask, request, jsonify, send_file, render_template_string
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename
from collections import defaultdict

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100 МБ лимит (TC-02)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Генерация ключа шифрования (AES-256)
ENCRYPTION_KEY = Fernet.generate_key()
cipher_suite = Fernet(ENCRYPTION_KEY)

# Счётчик попыток ввода пароля по IP (для TC-09)
password_attempts = defaultdict(lambda: {'count': 0, 'blocked_until': 0})
MAX_ATTEMPTS = 5
BLOCK_DURATION = 900  # 15 минут в секундах

# Инициализация БД с полем is_deleted (TC-10)
def init_db():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS files 
                 (id INTEGER PRIMARY KEY, token TEXT UNIQUE, password_hash TEXT, 
                  created_at TIMESTAMP, ttl_seconds INTEGER, download_limit INTEGER, 
                  download_count INTEGER, file_path TEXT, is_deleted INTEGER DEFAULT 0)''')
    conn.commit()
    conn.close()

init_db()

# Обработчик ошибки превышения размера (TC-02)
@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({"error": "Файл превышает максимальный размер 100 МБ"}), 413

# --- HTML Шаблоны ---

UPLOAD_HTML = '''
<!DOCTYPE html>
<html>
<head><title>SecureShare - Загрузка</title></head>
<body>
    <h2>Загрузить файл в SecureShare</h2>
    <form action="/upload" method="post" enctype="multipart/form-data">
        <input type="file" name="file" required><br><br>
        Пароль (необязательно): <input type="password" name="password"><br><br>
        Срок жизни (секунд): <input type="number" name="ttl" value="60" required><br><br>
        Лимит скачиваний: <input type="number" name="limit" value="5" required><br><br>
        <button type="submit">Создать ссылку</button>
    </form>
</body>
</html>
'''

SUCCESS_HTML = '''
<!DOCTYPE html>
<html>
<head><title>Файл загружен</title></head>
<body>
    <h2>Файл успешно загружен!</h2>
    <p>Ваша ссылка для скачивания (скопируйте или нажмите):</p>
    <a href="{{ link }}" target="_blank" style="font-size: 20px; color: blue;">{{ link }}</a>
    <p><i>Срок жизни: {{ ttl }} сек. Лимит скачиваний: {{ limit }}</i></p>
    <br>
    <a href="/">Загрузить ещё один файл</a>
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
</body>
</html>
'''

# --- Маршруты ---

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

    # Генерация уникального токена (UUID v4)
    token = str(uuid.uuid4())
    
    # Хэширование пароля (если задан)
    password_hash = None
    if password:
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    
    # Сохранение файла с шифрованием
    filename = secure_filename(file.filename)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{token}_{filename}")
    
    file_data = file.read()
    encrypted_data = cipher_suite.encrypt(file_data)
    with open(file_path, 'wb') as f:
        f.write(encrypted_data)
    
    # Запись в БД
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("INSERT INTO files (token, password_hash, created_at, ttl_seconds, download_limit, download_count, file_path, is_deleted) VALUES (?, ?, ?, ?, ?, 0, ?, 0)",
              (token, password_hash, datetime.datetime.now(), ttl, limit, file_path))
    conn.commit()
    conn.close()
    
    # Возвращаем красивую страницу с кликабельной ссылкой
    full_link = f"http://127.0.0.1:5000/d/{token}"
    return render_template_string(SUCCESS_HTML, link=full_link, ttl=ttl, limit=limit)

@app.route('/d/<token>', methods=['GET', 'POST'])
def download_file(token):
    client_ip = request.remote_addr
    
    # Проверка блокировки IP (TC-09)
    if password_attempts[client_ip]['blocked_until'] > time.time():
        remaining = int(password_attempts[client_ip]['blocked_until'] - time.time())
        return jsonify({"error": f"Превышено количество попыток. Попробуйте через {remaining} секунд"}), 429
    
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("SELECT * FROM files WHERE token=? AND is_deleted=0", (token,))
    file_record = c.fetchone()
    conn.close()
    
    if not file_record:
        return jsonify({"error": "Файл не найден или срок истек"}), 404
    
    # Распаковка кортежа
    fid, db_token, password_hash, created_at, ttl, limit, count, file_path, is_deleted = file_record
    
    # Проверка срока жизни (TC-06)
    created_dt = datetime.datetime.fromisoformat(created_at)
    if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
        delete_file(fid, file_path)
        return jsonify({"error": "Файл недоступен. Срок жизни истёк"}), 404
        
    # Проверка лимита скачиваний (TC-07)
    if count >= limit:
        delete_file(fid, file_path)
        return jsonify({"error": "Лимит скачиваний достигнут"}), 404

    # Проверка пароля (TC-04, TC-05, TC-09)
    if password_hash:
        if request.method == 'GET':
            return render_template_string(PASSWORD_HTML, token=token, error=None)
        elif request.method == 'POST':
            input_password = request.form.get('password').encode('utf-8')
            if not bcrypt.checkpw(input_password, password_hash):
                # Увеличиваем счётчик попыток
                password_attempts[client_ip]['count'] += 1
                
                if password_attempts[client_ip]['count'] >= MAX_ATTEMPTS:
                    password_attempts[client_ip]['blocked_until'] = time.time() + BLOCK_DURATION
                    return jsonify({"error": "Превышено количество попыток. Попробуйте через 15 минут"}), 429
                
                return render_template_string(PASSWORD_HTML, token=token, error="Неверный пароль"), 401
    
    # Увеличение счётчика скачиваний
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("UPDATE files SET download_count = download_count + 1 WHERE id=?", (fid,))
    conn.commit()
    conn.close()
    
    # Дешифрование файла
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = cipher_suite.decrypt(encrypted_data)
    
    # Определяем оригинальное имя файла и его MIME-тип
    original_filename = os.path.basename(file_path).split('_', 1)[1]
    mimetype = mimetypes.guess_type(original_filename)[0] or 'application/octet-stream'
    
    # Отладочный вывод - посмотрите его в терминале!
    print(f"[DEBUG] Имя файла: {original_filename}, MIME-тип: {mimetype}")
    
    from io import BytesIO
    return send_file(
        BytesIO(decrypted_data), 
        as_attachment=True, 
        download_name=original_filename,
        mimetype=mimetype
    )

# --- Вспомогательные функции ---

def delete_file(fid, file_path):
    # Удаляем физический файл
    if os.path.exists(file_path):
        os.remove(file_path)
    # Помечаем запись в БД как удалённую (TC-10)
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("UPDATE files SET is_deleted = 1 WHERE id=?", (fid,))
    conn.commit()
    conn.close()

# Планировщик автоудаления (TC-10)
def cleanup_expired_files():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("SELECT id, file_path, created_at, ttl_seconds FROM files WHERE is_deleted=0")
    records = c.fetchall()
    
    for record in records:
        fid, file_path, created_at, ttl = record
        created_dt = datetime.datetime.fromisoformat(created_at)
        if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
            delete_file(fid, file_path)
            print(f"[Scheduler] Файл {fid} удалён по истечении срока")
    conn.close()

scheduler = BackgroundScheduler()
scheduler.add_job(func=cleanup_expired_files, trigger="interval", minutes=5)
scheduler.start()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
