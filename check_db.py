import sqlite3
import os

# Проверяем, существует ли файл базы данных
DB_FILE = 'secureshare.db'

if not os.path.exists(DB_FILE):
    print(f"❌ Ошибка: файл '{DB_FILE}' не найден в текущей папке!")
    print(f"   Текущая папка: {os.getcwd()}")
    print("   Убедись, что:")
    print("   1. Ты запустила сервер хотя бы один раз (python app.py)")
    print("   2. Ты загрузила хотя бы один файл через сайт")
    print("   3. Ты запускаешь скрипт из той же папки, где лежит secureshare.db")
    exit(1)

try:
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Проверяем, существует ли таблица files
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='files'")
    if not c.fetchone():
        print("❌ Ошибка: таблица 'files' не найдена в базе данных.")
        print("   Возможно, сервер не был запущен или база повреждена.")
        conn.close()
        exit(1)
    
    # Читаем все записи
    c.execute("SELECT id, token, download_count, is_deleted FROM files")
    records = c.fetchall()
    
    print("=" * 60)
    print(f"📊 База данных: {DB_FILE}")
    print(f"📁 Всего записей: {len(records)}")
    print("=" * 60)
    
    if len(records) == 0:
        print("⚠️  База данных пустая. Загрузи файл через сайт и попробуй снова.")
    else:
        for row in records:
            fid, token, count, is_deleted = row
            status = "🗑 УДАЛЁН" if is_deleted == 1 else "✅ АКТИВЕН"
            short_token = token[:8] + "..." if len(token) > 8 else token
            print(f"\n  ID: {fid}")
            print(f"  Токен: {short_token}")
            print(f"  Скачиваний: {count}")
            print(f"  Статус: {status}")
    
    conn.close()
    print("\n" + "=" * 60)
    print("✅ Проверка завершена успешно!")
    
except sqlite3.Error as e:
    print(f"❌ Ошибка работы с базой данных: {e}")
except Exception as e:
    print(f"❌ Неизвестная ошибка: {e}")

