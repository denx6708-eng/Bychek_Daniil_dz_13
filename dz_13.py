import os
import sys
import json
import requests

# ----------------------------------------------------------------------
# 1. Настройка API-ключа
# ----------------------------------------------------------------------
# Приоритет: переменная окружения VT_API_KEY, если не задана — используется значение по умолчанию.
# Внимание: не рекомендуется хранить ключи в коде. Используйте переменные окружения.
API_KEY = os.getenv("VT_API_KEY")
if not API_KEY:
    # Если ключ не найден, можно запросить его у пользователя или выдать ошибку.
    print("ОШИБКА: Не задан API-ключ VirusTotal.")
    print("Укажите ключ в переменной окружения VT_API_KEY или отредактируйте переменную API_KEY в скрипте.")
    sys.exit(1)

# ----------------------------------------------------------------------
# 2. URL для запроса (статус сканирования файла по его хешу)
# ----------------------------------------------------------------------
# Используем хеш тестового файла EICAR (обнаруживается большинством антивирусов).
FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"  # MD5 EICAR
url = f"https://www.virustotal.com/api/v3/files/{FILE_HASH}"

# ----------------------------------------------------------------------
# 3. Выполнение запроса с авторизацией
# ----------------------------------------------------------------------
headers = {
    "x-apikey": API_KEY,
    "Accept": "application/json"
}

try:
    response = requests.get(url, headers=headers)
    response.raise_for_status()  # Проверка на HTTP ошибки
except requests.exceptions.RequestException as e:
    print(f"Ошибка при выполнении запроса: {e}")
    if hasattr(e, 'response') and e.response is not None:
        print(f"Код ответа: {e.response.status_code}")
        print(f"Тело ответа: {e.response.text}")
    sys.exit(1)

# ----------------------------------------------------------------------
# 4. Обработка и вывод JSON-ответа
# ----------------------------------------------------------------------
try:
    data = response.json()
    # Выводим с отступами для удобочитаемости
    print(json.dumps(data, indent=2, ensure_ascii=False))
except json.JSONDecodeError as e:
    print(f"Ошибка разбора JSON: {e}")
    print("Полученный текст:", response.text)
    sys.exit(1)

# ----------------------------------------------------------------------
# 5. Дополнительно: извлечение краткого статуса (количество детектов)
# ----------------------------------------------------------------------
if 'data' in data and 'attributes' in data['data']:
    stats = data['data']['attributes'].get('last_analysis_stats', {})
    malicious = stats.get('malicious', 0)
    total = sum(stats.values())
    print(f"\nКраткий статус: {malicious} из {total} антивирусов определили файл как вредоносный.")
else:
    print("\nНе удалось извлечь статистику анализа.")
