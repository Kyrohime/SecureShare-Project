   import sqlite3

   # Подключаемся к базе
   conn = sqlite3.connect('secureshare.db')
   c = conn.cursor()
   
   # Смотрим все файлы и их статус удаления
   c.execute("SELECT id, token, is_deleted FROM files")
   records = c.fetchall()
   
   print("--- Статус файлов в базе данных ---")
   for row in records:
       status = "УДАЛЁН (is_deleted=1)" if row[2] == 1 else "АКТИВЕН (is_deleted=0)"
       print(f"ID: {row[0]} | Токен: {row[1][:8]}... | Статус: {status}")
       
   conn.close()
