import os
import uuid
import sqlite3
import datetime
import bcrypt
import time
import logging
from flask import Flask, request, jsonify, send_file, render_template_string
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename
from collections import defaultdict
from io import BytesIO
import mimetypes

# --- Логирование ---
logging.basicConfig(
    filename='secureshare.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100 МБ лимит
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Ключ шифрования (AES-256 через Fernet)
ENCRYPTION_KEY = Fernet.generate_key()
cipher_suite = Fernet(ENCRYPTION_KEY)

# Счётчик попыток ввода пароля по IP (TC-09)
password_attempts = defaultdict(lambda: {'count': 0, 'blocked_until': 0})
MAX_ATTEMPTS = 5
BLOCK_DURATION = 900  # 15 минут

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
    return render_template_string(ERROR_PAGE, 
                                  title="Файл слишком большой",
                                  message="Файл превышает максимальный размер 100 МБ"), 413

# --- CSS-стили (фиолетовая тема по макетам дизайнера) ---
STYLES = '''
<style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        font-family: -apple-system, 'Segoe UI', Roboto, Arial, sans-serif;
        background: #f7f7fb;
        display: flex;
        justify-content: center;
        align-items: center;
        min-height: 100vh;
        padding: 20px;
    }
    .container {
        background: white;
        border-radius: 16px;
        box-shadow: 0 4px 20px rgba(0,0,0,0.08);
        padding: 32px;
        width: 100%;
        max-width: 480px;
    }
    .logo {
        text-align: center;
        font-weight: 700;
        font-size: 22px;
        color: #2d2d2d;
    }
    .logo-sub {
        text-align: center;
        color: #888;
        font-size: 13px;
        margin-bottom: 24px;
    }
    h2 { text-align: center; margin-bottom: 20px; color: #2d2d2d; font-size: 20px; }
    .dropzone {
        border: 2px dashed #b0a8f5;
        background: #f4f2ff;
        border-radius: 12px;
        padding: 40px 20px;
        text-align: center;
        color: #666;
        cursor: pointer;
        transition: 0.2s;
        margin-bottom: 16px;
    }
    .dropzone:hover, .dropzone.dragover { background: #e8e4ff; border-color: #8b7cf6; }
    .dropzone input[type=file] { display: none; }
    .field { margin-bottom: 14px; }
    .field label { display: block; font-size: 13px; color: #555; margin-bottom: 6px; }
    .field input, .field select {
        width: 100%;
        padding: 10px 12px;
        border: 1px solid #ddd;
        border-radius: 8px;
        font-size: 14px;
    }
    .field input:focus, .field select:focus { outline: none; border-color: #8b7cf6; }
    .btn {
        width: 100%;
        background: #8b7cf6;
        color: white;
        border: none;
        padding: 12px;
        border-radius: 8px;
        font-size: 15px;
        font-weight: 600;
        cursor: pointer;
        transition: 0.2s;
    }
    .btn:hover { background: #7565e8; }
    .btn-secondary { background: #e8e4ff; color: #5b4bc4; margin-top: 10px; }
    .quick-btn {
        background: #e8e4ff;
        color: #5b4bc4;
        border: none;
        padding: 6px 12px;
        border-radius: 6px;
        font-size: 12px;
        cursor: pointer;
        font-weight: 600;
        margin-right: 4px;
        margin-top: 4px;
    }
    .quick-btn:hover { background: #d4ccff; }
    .link-box {
        display: flex;
        gap: 8px;
        margin: 16px 0;
    }
    .link-box input {
        flex: 1;
        padding: 10px;
        border: 1px solid #ddd;
        border-radius: 8px;
        font-size: 13px;
        background: #f9f9fb;
    }
    .copy-btn {
        background: #e8e4ff;
        color: #5b4bc4;
        border: none;
        padding: 0 14px;
        border-radius: 8px;
        cursor: pointer;
        font-size: 13px;
        font-weight: 600;
    }
    .info { color: #888; font-size: 13px; text-align: center; margin-top: 10px; }
    .error-box {
        background: #fff0f0;
        border: 1px solid #ffb3b3;
        color: #c0392b;
        padding: 14px;
        border-radius: 8px;
        margin-bottom: 16px;
        text-align: center;
    }
    @media (max-width: 480px) {
        .container { padding: 20px; }
        .dropzone { padding: 24px 12px; }
    }
</style>
'''

# --- Шаблоны страниц ---

UPLOAD_PAGE = STYLES + '''
<div class="container">
    <div class="logo">SecureShare</div>
    <div class="logo-sub">Безопасный обмен данными</div>
    <form action="/upload" method="post" enctype="multipart/form-data" id="uploadForm">
        <label class="dropzone" id="dropzone">
            <span id="fileLabel">Перетащите файл сюда или нажмите для выбора</span>
            <input type="file" name="file" id="fileInput" required>
        </label>
        <div class="field">
            <label>Пароль (необязательно)</label>
            <input type="password" name="password" placeholder="Оставьте пустым, если не нужен">
        </div>
        <div class="field">
            <label>Срок жизни (секунды)</label>
            <input type="number" name="ttl" id="ttlInput" value="60" min="10" max="604800" required>
            <div style="margin-top: 6px;">
                <button type="button" class="quick-btn" onclick="setTtl(60)">1 мин</button>
                <button type="button" class="quick-btn" onclick="setTtl(3600)">1 час</button>
                <button type="button" class="quick-btn" onclick="setTtl(86400)">1 день</button>
                <button type="button" class="quick-btn" onclick="setTtl(604800)">1 неделя</button>
            </div>
        </div>
        <div class="field">
            <label>Лимит скачиваний</label>
            <input type="number" name="limit" value="5" min="1" max="100" required>
        </div>
        <button type="submit" class="btn">Загрузить</button>
    </form>
</div>
<script>
    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('fileInput');
    const fileLabel = document.getElementById('fileLabel');
    fileInput.addEventListener('change', () => {
        if (fileInput.files.length) fileLabel.textContent = 'Выбрано: ' + fileInput.files[0].name;
    });
    ['dragover','dragenter'].forEach(e => dropzone.addEventListener(e, ev => { 
        ev.preventDefault(); 
        dropzone.classList.add('dragover'); 
    }));
    ['dragleave','drop'].forEach(e => dropzone.addEventListener(e, ev => { 
        ev.preventDefault(); 
        dropzone.classList.remove('dragover'); 
    }));
    dropzone.addEventListener('drop', ev => { 
        fileInput.files = ev.dataTransfer.files; 
        fileLabel.textContent = 'Выбрано: ' + fileInput.files[0].name; 
    });
    function setTtl(seconds) {
        document.getElementById('ttlInput').value = seconds;
    }
</script>
'''

SUCCESS_PAGE = STYLES + '''
<div class="container">
    <div class="logo">SecureShare</div>
    <div class="logo-sub">Безопасный обмен данными</div>
    <h2>Ссылка готова!</h2>
    <div class="link-box">
        <input type="text" id="linkField" value="{{ link }}" readonly>
        <button class="copy-btn" onclick="copyLink()">Копировать</button>
    </div>
    <p class="info">Файл защищён. Ссылка действительна {{ ttl_label }}. Лимит: {{ limit }} скачиваний.</p>
    <a href="/" style="text-decoration:none;"><button class="btn btn-secondary">Загрузить ещё</button></a>
</div>
<script>
    function copyLink() {
        const f = document.getElementById('linkField');
        f.select();
        document.execCommand('copy');
        event.target.textContent = '✓ Скопировано';
    }
</script>
'''

PASSWORD_PAGE = STYLES + '''
<div class="container">
    <div class="logo">SecureShare</div>
    <div class="logo-sub">Безопасный обмен данными</div>
    <h2>Файл готов к скачиванию</h2>
    {% if error %}<div class="error-box">{{ error }}</div>{% endif %}
    <form action="/d/{{ token }}" method="post">
        <div class="field">
            <label>Введите пароль</label>
            <input type="password" name="password" required autofocus>
        </div>
        <button type="submit" class="btn">Скачать</button>
    </form>
</div>
'''

DOWNLOAD_PAGE = STYLES + '''
<div class="container">
    <div class="logo">SecureShare</div>
    <div class="logo-sub">Безопасный обмен данными</div>
    <h2>Файл готов к скачиванию</h2>
    <form action="/d/{{ token }}" method="post">
        <button type="submit" class="btn">Скачать</button>
    </form>
</div>
'''

ERROR_PAGE = STYLES + '''
<div class="container">
    <div class="logo">SecureShare</div>
    <div class="logo-sub">Безопасный обмен данными</div>
    <h2>{{ title }}</h2>
    <div class="error-box">{{ message }}</div>
    <a href="/" style="text-decoration:none;"><button class="btn btn-secondary">На главную</button></a>
</div>
'''

# --- Маршруты ---

@app.route('/')
def index():
    return render_template_string(UPLOAD_PAGE)

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files or request.files['file'].filename == '':
        return render_template_string(ERROR_PAGE, title="Ошибка", message="Файл не выбран"), 400
    
    file = request.files['file']
    password = request.form.get('password')
    ttl = int(request.form.get('ttl', 60))
    limit = int(request.form.get('limit', 5))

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
    
    # Определяем читаемое название срока
    ttl_labels = {60: '1 минуту', 3600: '1 час', 86400: '1 день', 604800: '1 неделю'}
    ttl_label = ttl_labels.get(ttl, f"{ttl} секунд")
    
    full_link = f"http://127.0.0.1:5000/d/{token}"
    logging.info(f"Файл загружен: {filename}, токен: {token[:8]}, TTL: {ttl}")
    
    return render_template_string(SUCCESS_PAGE, link=full_link, ttl_label=ttl_label, limit=limit)

@app.route('/d/<token>', methods=['GET', 'POST'])
def download_file(token):
    client_ip = request.remote_addr
    
    # Проверка блокировки IP (TC-09)
    if password_attempts[client_ip]['blocked_until'] > time.time():
        remaining = int(password_attempts[client_ip]['blocked_until'] - time.time())
        return render_template_string(ERROR_PAGE, 
                                      title="Доступ заблокирован",
                                      message=f"Превышено количество попыток. Попробуйте через {remaining} секунд"), 429
    
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("SELECT * FROM files WHERE token=? AND is_deleted=0", (token,))
    file_record = c.fetchone()
    conn.close()
    
    if not file_record:
        return render_template_string(ERROR_PAGE, 
                                      title="Файл недоступен",
                                      message="Файл не найден или срок его хранения истёк"), 404
    
    # Распаковка кортежа
    fid, db_token, password_hash, created_at, ttl, limit, count, file_path, is_deleted = file_record
    
    # Проверка срока жизни (TC-06)
    created_dt = datetime.datetime.fromisoformat(created_at)
    if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
        delete_file(fid, file_path)
        return render_template_string(ERROR_PAGE, 
                                      title="Файл недоступен",
                                      message="Файл недоступен. Срок жизни истёк"), 404
        
    # Проверка лимита скачиваний (TC-07)
    if count >= limit:
        delete_file(fid, file_path)
        return render_template_string(ERROR_PAGE, 
                                      title="Файл недоступен",
                                      message="Лимит скачиваний достигнут"), 404

    # Проверка пароля (TC-04, TC-05, TC-09)
    if password_hash:
        if request.method == 'GET':
            return render_template_string(PASSWORD_PAGE, token=token, error=None)
        elif request.method == 'POST':
            input_password = request.form.get('password', '').encode('utf-8')
            if not bcrypt.checkpw(input_password, password_hash):
                # Увеличиваем счётчик попыток
                password_attempts[client_ip]['count'] += 1
                logging.warning(f"Неверный пароль для токена {token[:8]} с IP {client_ip}")
                
                if password_attempts[client_ip]['count'] >= MAX_ATTEMPTS:
                    password_attempts[client_ip]['blocked_until'] = time.time() + BLOCK_DURATION
                    return render_template_string(ERROR_PAGE, 
                                                  title="Доступ заблокирован",
                                                  message="Превышено количество попыток. Попробуйте через 15 минут"), 429
                
                return render_template_string(PASSWORD_PAGE, token=token, error="Неверный пароль"), 401
    elif request.method == 'GET':
        # Файл без пароля - показываем кнопку скачивания
        return render_template_string(DOWNLOAD_PAGE, token=token)
    
    # Увеличение счётчика скачиваний
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("UPDATE files SET download_count = download_count + 1 WHERE id=?", (fid,))
    conn.commit()
    conn.close()
    
    # Дешифрование и отправка файла
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = cipher_suite.decrypt(encrypted_data)
    
    # Определяем оригинальное имя файла и MIME-тип
    original_filename = os.path.basename(file_path).split('_', 1)[1]
    mimetype = mimetypes.guess_type(original_filename)[0] or 'application/octet-stream'
    
    logging.info(f"Файл скачан: {original_filename}, токен: {token[:8]}")
    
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
    logging.info(f"Файл {fid} удалён (is_deleted=1)")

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
