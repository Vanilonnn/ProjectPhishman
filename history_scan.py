#!/usr/bin/env python3
"""
Импортёр фишинговых доменов из CSV файла в базу данных
Специально для файлов формата: LD,TYPE,TYPO,domain
"""
import json
import re
import sqlite3
from datetime import datetime, timezone
import sys
import os
import time
import logging
from typing import List, Tuple, Optional, Dict, Any
import requests
from urllib.parse import urlparse
import concurrent.futures
import csv

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('csv_importer.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)


class CSVImporter:
    """Импортёр доменов из CSV файла в базу данных"""

    def __init__(self, db_path: str = "phishing_domains.db"):
        self.db_path = db_path
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        })
        self.detector = PhishingDomainDetector()
        self.init_database()

    def init_database(self):
        """Инициализация базы данных"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Проверяем существование таблицы и ее структуру
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='phishing_domains'")
        if not cursor.fetchone():
            logger.error(f"Таблица phishing_domains не найдена в {self.db_path}")
            logger.error("Пожалуйста, сначала запустите monitor.py для создания БД")
            conn.close()
            raise Exception(f"Таблица phishing_domains не найдена в {self.db_path}")

        # Проверяем структуру таблицы
        cursor.execute("PRAGMA table_info(phishing_domains)")
        columns = cursor.fetchall()
        column_names = [col[1] for col in columns]

        logger.info(f"Структура таблицы: {', '.join(column_names)}")

        conn.close()
        logger.info(f"База данных подключена: {self.db_path}")

    def load_domains_from_csv(self, file_path: str) -> List[Dict[str, Any]]:
        """Загружает домены из CSV файла"""
        domains_data = []

        if not os.path.exists(file_path):
            logger.error(f"Файл не найден: {file_path}")
            return domains_data

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)

                for row_num, row in enumerate(reader, 1):
                    # Пропускаем пустые строки
                    if not row or len(row) == 0:
                        continue

                    # Пропускаем строки с меньшим количеством полей
                    if len(row) < 3:
                        logger.warning(f"Строка {row_num}: недостаточно полей: {row}")
                        continue

                    # Проверяем, является ли это заголовком
                    if row_num == 1 and row[0].upper() == 'LD' and row[1].upper() == 'TYPE' and row[
                        2].upper() == 'TYPO':
                        logger.info("Пропускаем заголовок CSV")
                        continue

                    # Извлекаем данные
                    domain = self.clean_domain(row[2])  # TYPO колонка содержит домен
                    if not domain:
                        logger.warning(f"Строка {row_num}: некорректный домен: {row[2]}")
                        continue

                    domains_data.append({
                        'domain': domain,
                        'ld_score': row[0] if len(row) > 0 else '',
                        'type_code': row[1] if len(row) > 1 else '',
                        'row_number': row_num
                    })

            logger.info(f"Загружено {len(domains_data)} доменов из {file_path}")

            # Показываем примеры загруженных доменов
            if domains_data:
                logger.info(f"Примеры загруженных доменов:")
                for i in range(min(3, len(domains_data))):
                    logger.info(f"  {domains_data[i]['domain']} [{domains_data[i].get('type_code', '')}]")

            return domains_data

        except Exception as e:
            logger.error(f"Ошибка при загрузке файла {file_path}: {e}")
            return []

    def clean_domain(self, domain_str: str) -> str:
        """Очищает строку от лишних символов и извлекает домен"""
        if not domain_str or domain_str.strip() == '':
            return ""

        domain_str = domain_str.strip().lower()

        # Убираем возможные кавычки
        domain_str = domain_str.strip('"\'')

        # Проверяем, что это валидный домен (упрощенная проверка)
        if '.' in domain_str and len(domain_str) > 3:
            # Убираем протокол если есть
            if '://' in domain_str:
                domain_str = domain_str.split('://')[1]

            # Убираем путь если есть
            domain_str = domain_str.split('/')[0]

            # Убираем порт если есть
            domain_str = domain_str.split(':')[0]

            return domain_str

        return ""

    def search_domain_on_crtsh(self, domain: str) -> Optional[Dict[str, Any]]:
        """Ищет информацию о домене на crt.sh"""
        try:
            base_url = "https://crt.sh/"
            params = {
                'q': domain,
                'output': 'json'
            }

            logger.debug(f"Поиск на crt.sh: {domain}")

            response = self.session.get(base_url, params=params, timeout=30)
            response.raise_for_status()

            if not response.text.strip():
                logger.debug(f"Нет данных на crt.sh для: {domain}")
                return None

            data = response.json()

            if not data:
                logger.debug(f"Пустой ответ от crt.sh для: {domain}")
                return None

            # Ищем запись с точным совпадением домена
            for item in data:
                # Проверяем common_name
                if 'common_name' in item and item['common_name']:
                    if item['common_name'].lower() == domain.lower():
                        return self.process_crt_item(item, domain)

                # Проверяем name_value
                if 'name_value' in item and item['name_value']:
                    for name in item['name_value'].split('\n'):
                        if name.strip().lower() == domain.lower():
                            return self.process_crt_item(item, domain)

            # Если точного совпадения нет, берем первую запись
            logger.debug(f"Точного совпадения не найдено для {domain}, беру первую запись")
            return self.process_crt_item(data[0], domain)

        except requests.exceptions.RequestException as e:
            logger.error(f"Ошибка при поиске {domain}: {e}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Ошибка парсинга JSON для {domain}: {e}")
            return None
        except Exception as e:
            logger.error(f"Неожиданная ошибка для {domain}: {e}")
            return None

    def process_crt_item(self, item: Dict, domain: str) -> Dict[str, Any]:
        """Обрабатывает запись из crt.sh"""
        return {
            'domain': domain,
            'issuer_name': item.get('issuer_name', ''),
            'common_name': item.get('common_name', domain),
            'not_before': item.get('not_before', ''),
            'not_after': item.get('not_after', ''),
            'serial_number': item.get('serial_number', ''),
            'entry_timestamp': item.get('entry_timestamp', ''),
            'certificate_info': json.dumps(item, ensure_ascii=False)
        }

    def extract_issuer_organization(self, issuer_string: str) -> str:
        """Извлекает организацию издателя из строки"""
        if not issuer_string:
            return ""

        # Пытаемся найти O= (Organization)
        match = re.search(r'O=([^,]+)', issuer_string)
        if match:
            return match.group(1).strip()

        # Пытаемся найти CN= (Common Name)
        match = re.search(r'CN=([^,]+)', issuer_string)
        if match:
            return match.group(1).strip()

        return issuer_string.strip()

    def map_type_code_to_phishing_type(self, type_code: str, domain: str) -> str:
        """Сопоставляет код типа из CSV с типом фишинга для БД"""
        type_mapping = {
            'SPS': 'phishing_variant',  # goldapples.ru
            'DI': 'phishing_variant',  # golda.pple.ru, gol.dapple.ru
            'HR': 'phishing_typosquatting',  # qoldapple.ru, g0ldapple.ru
            'CO': 'phishing_variant',  # golapple.ru, goldaple.ru
            'HI': 'phishing_variant',  # gold-apple.ru
            'TLD': 'phishing_tld',  # goldapple.ae, goldapple.at
            'TLD2': 'phishing_subdomain',  # goldapple.12hp.at
            'TLD3': 'phishing_subdomain',  # goldapple.apps.lair.io
        }

        # Сначала проверяем детектором
        rule_info = self.detector.check_similarity(domain)
        if rule_info:
            return self.detector.get_phishing_type(domain, rule_info[0])

        # Если детектор не определил, используем mapping
        return type_mapping.get(type_code, 'phishing_generic')

    def map_type_code_to_severity(self, type_code: str, domain: str) -> str:
        """Сопоставляет код типа с уровнем серьезности"""
        # Сначала проверяем детектором
        rule_info = self.detector.check_similarity(domain)
        if rule_info:
            return self.detector.get_severity_level(rule_info[0], domain)

        # Если детектор не определил, используем правила
        severity_mapping = {
            'TLD': 'CRITICAL',  # Другой TLD
            'TLD2': 'CRITICAL',  # Вложенный домен
            'TLD3': 'CRITICAL',  # Глубоко вложенный
            'HR': 'HIGH',  # Тайпсквоттинг
            'SPS': 'MEDIUM',  # Похожее имя
            'DI': 'MEDIUM',  # Разделение слова
            'CO': 'MEDIUM',  # Пропущенные символы
            'HI': 'LOW',  # Дефис в имени
        }

        return severity_mapping.get(type_code, 'LOW')

    def domain_exists(self, domain: str) -> bool:
        """Проверяет, существует ли домен в базе"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Поле называется phishing_domain (не domain)
            cursor.execute('SELECT id FROM phishing_domains WHERE phishing_domain = ?', (domain,))
            exists = cursor.fetchone() is not None
            return exists
        except sqlite3.Error as e:
            logger.error(f"Ошибка БД при проверке домена {domain}: {e}")
            return False
        finally:
            conn.close()

    def analyze_domain(self, domain: str, type_code: str = "") -> Tuple[Optional[str], str, str, str, str]:
        """Анализирует домен и возвращает информацию о нем"""
        # Проверяем, является ли домен фишинговым
        rule_info = self.detector.check_similarity(domain)

        if not rule_info:
            # Если детектор не нашел, но у нас есть тип из CSV, все равно обрабатываем
            if type_code:
                phishing_type = self.map_type_code_to_phishing_type(type_code, domain)
                severity = self.map_type_code_to_severity(type_code, domain)

                # Генерируем описание на основе типа
                descriptions = {
                    'TLD': f"Другой TLD: {domain.split('.')[-1]}",
                    'TLD2': "Вложенный домен 2-го уровня",
                    'TLD3': "Вложенный домен 3-го уровня",
                    'HR': "Тайпсквоттинг (замена символов)",
                    'SPS': "Похожее имя домена",
                    'DI': "Разделение слова точками",
                    'CO': "Пропущенные/добавленные символы",
                    'HI': "Разделение слова дефисом",
                }

                description = descriptions.get(type_code, f"Тип из CSV: {type_code}")
                rule_info = (type_code, description)
            else:
                logger.debug(f"Домен не является фишинговым: {domain}")
                return None, "", "", "", ""

        # Определяем тип фишинга и уровень серьезности
        phishing_type = self.detector.get_phishing_type(domain, rule_info[0]) if rule_info[0] != type_code else \
            self.map_type_code_to_phishing_type(type_code, domain)
        severity = self.detector.get_severity_level(rule_info[0], domain) if rule_info[0] != type_code else \
            self.map_type_code_to_severity(type_code, domain)

        # Извлекаем часть поддомена
        subdomain_part = self.detector.extract_subdomain_part(domain)

        # Генерируем поисковый паттерн
        search_pattern = self.detector.generate_search_pattern(domain)

        return rule_info, phishing_type, severity, subdomain_part, search_pattern

    def save_domain(self, domain_data: Dict[str, Any], crt_info: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        """Сохраняет домен в базу данных"""
        domain = domain_data['domain']
        type_code = domain_data.get('type_code', '')
        ld_score = domain_data.get('ld_score', '')
        row_number = domain_data.get('row_number', 'N/A')

        # Проверяем, существует ли уже в базе
        if self.domain_exists(domain):
            return False, f"Уже существует в БД (строка {row_number})"

        # Анализируем домен
        rule_info, phishing_type, severity, subdomain_part, search_pattern = self.analyze_domain(domain, type_code)

        if not rule_info:
            return False, f"Не является фишинговым (строка {row_number})"

        # Извлекаем информацию об издателе
        issuer_org = ""
        if crt_info and 'issuer_name' in crt_info:
            issuer_org = self.extract_issuer_organization(crt_info['issuer_name'])

        # Генерируем путь для скриншота
        screenshot_filename = f"{domain.replace('.', '_').replace('-', '_')}.png"
        screenshot_path = os.path.join("screenshots", screenshot_filename)

        # Формируем заметки
        notes_parts = [
            f"Импортировано из CSV (строка {row_number})",
            f"LD: {ld_score} | Тип: {type_code}",
            rule_info[1]
        ]

        if crt_info:
            notes_parts.append(f"Найден на crt.sh")

        notes = " | ".join(notes_parts)

        # Формируем теги
        tags = f"csv_import,type_{type_code}"
        if ld_score:
            tags += f",ld_{ld_score}"

        # Сохраняем в базу
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO phishing_domains (
                    phishing_domain, target_domain, phishing_type, severity,
                    detection_timestamp, certificate_start, certificate_end,
                    issuer, certificate_info, search_pattern, subdomain_part,
                    is_verified, false_positive, verification_date, verified_by,
                    notes, tags, screenshot_path, screenshot_taken,
                    screenshot_timestamp, http_status, html_title,
                    meta_description, last_checked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                domain,  # phishing_domain
                self.detector.target_domain,  # target_domain
                phishing_type,  # phishing_type
                severity,  # severity
                datetime.now(timezone.utc).isoformat(),  # detection_timestamp
                crt_info.get('not_before') if crt_info else None,  # certificate_start
                crt_info.get('not_after') if crt_info else None,  # certificate_end
                issuer_org,  # issuer
                crt_info.get('certificate_info', '{}') if crt_info else '{}',  # certificate_info
                search_pattern,  # search_pattern
                subdomain_part,  # subdomain_part
                0,  # is_verified
                0,  # false_positive
                None,  # verification_date
                None,  # verified_by
                notes,  # notes
                tags,  # tags
                screenshot_path,  # screenshot_path
                0,  # screenshot_taken
                None,  # screenshot_timestamp
                None,  # http_status
                None,  # html_title
                None,  # meta_description
                datetime.now(timezone.utc).isoformat()  # last_checked
            ))

            conn.commit()

            logger.info(f"Сохранен домен: {domain} (строка {row_number})")
            return True, f"Успешно сохранен (строка {row_number})"

        except sqlite3.IntegrityError as e:
            # Это может произойти, если домен был добавлен другим потоком
            logger.warning(f"Ошибка целостности для {domain}: {e}")
            return False, f"Дубликат (добавлен другим потоком) (строка {row_number})"
        except Exception as e:
            logger.error(f"Ошибка при сохранении домена {domain}: {e}")
            return False, f"Ошибка при сохранении: {e} (строка {row_number})"
        finally:
            conn.close()


class PhishingDomainDetector:
    """Детектор фишинговых доменов"""

    def __init__(self, target_domain: str = "goldapple.ru"):
        self.target_domain = target_domain.lower()
        self.target_name = self.target_domain.split('.')[0]
        self.target_tld = self.target_domain.split('.')[1]

    def get_phishing_type(self, domain: str, rule_type: str) -> str:
        """Определяет тип фишинга"""
        if self.is_goldapple_nested(domain):
            return 'phishing_subdomain'

        type_mapping = {
            'typosquatting': 'phishing_typosquatting',
            'extra_chars': 'phishing_variant',
            'char_manipulation': 'phishing_variant',
            'homoglyphs': 'phishing_homoglyph',
            'word_splitting': 'phishing_variant',
            'combinations': 'phishing_combination',
            'different_tld': 'phishing_tld',
            'tld_replacement': 'phishing_tld',
            'nested_goldapple': 'phishing_subdomain',
            'goldapple_in_subdomain': 'phishing_subdomain',
            'exact_match_different_tld': 'phishing_exact_tld',
            'contains_exact_name': 'phishing_contains',
            'SPS': 'phishing_variant',
            'DI': 'phishing_variant',
            'HR': 'phishing_typosquatting',
            'CO': 'phishing_variant',
            'HI': 'phishing_variant',
            'TLD': 'phishing_tld',
            'TLD2': 'phishing_subdomain',
            'TLD3': 'phishing_subdomain',
        }

        return type_mapping.get(rule_type, 'phishing_generic')

    def get_severity_level(self, rule_type: str, domain: str) -> str:
        """Определяет уровень серьезности"""
        if self.is_goldapple_nested(domain) or rule_type in ['exact_match_different_tld', 'nested_goldapple', 'TLD2',
                                                             'TLD3']:
            return 'CRITICAL'
        elif rule_type in ['typosquatting', 'homoglyphs', 'tld_replacement', 'HR', 'TLD']:
            return 'HIGH'
        elif rule_type in ['char_manipulation', 'combinations', 'different_tld', 'SPS', 'DI', 'CO']:
            return 'MEDIUM'
        else:
            return 'LOW'

    def extract_subdomain_part(self, domain: str) -> str:
        """Извлекает часть поддомена"""
        parts = domain.split('.')

        # Ищем goldapple в домене
        for i, part in enumerate(parts):
            if 'goldapple' in part.lower():
                # Если goldapple не первый компонент, берем предыдущий
                if i > 0:
                    return parts[i - 1]
                # Если goldapple первый, но есть следующий компонент
                elif i == 0 and len(parts) > 2:
                    return parts[i + 1] if 'goldapple' not in parts[i + 1].lower() else ''

        return ""

    def generate_search_pattern(self, domain: str) -> str:
        """Генерирует поисковый паттерн"""
        parts = domain.split('.')

        for i, part in enumerate(parts):
            if 'goldapple' in part.lower():
                if i > 0:
                    return f"%.goldapple.%"
                else:
                    return f"goldapple.%"

        return f"%goldapple%"

    def is_goldapple_nested(self, domain: str) -> bool:
        """Проверяет домены типа goldapple.*.tld"""
        parts = domain.lower().split('.')

        if len(parts) < 3:
            return False

        for i in range(len(parts) - 2):
            if 'goldapple' in parts[i]:
                return True

        return False

    def check_similarity(self, domain: str) -> Optional[Tuple[str, str]]:
        """Проверяет домен на сходство с target_domain"""
        domain_lower = domain.lower()

        # Пропускаем поддомены нашего сайта
        if domain_lower.endswith(f".{self.target_domain}"):
            return None

        # Проверка на goldapple.*.tld
        if self.is_goldapple_nested(domain_lower):
            return ('nested_goldapple', f"Вложенный домен")

        # Точное совпадение имени (но другой TLD)
        if self.target_name in domain_lower:
            if domain_lower.count('.') == 1:
                name_part = domain_lower.split('.')[0]
                if name_part == self.target_name:
                    tld = domain.split('.')[-1]
                    if tld.lower() != self.target_tld:
                        return ('exact_match_different_tld', f"Точное совпадение имени, но другой TLD: .{tld}")

        # Проверка на тайпсквоттинг
        typos = [
            ('qoldapple', 'Тайпсквоттинг (g -> q)'),
            ('g0ldapple', 'Тайпсквоттинг (o -> 0)'),
            ('go1dapple', 'Тайпсквоттинг (l -> 1)'),
            ('goldapp1e', 'Тайпсквоттинг (l -> 1)'),
        ]

        for typo_pattern, description in typos:
            if typo_pattern in domain_lower:
                return ('typosquatting', description)

        # Проверка на разделение слова точками
        if 'golda.pple' in domain_lower or 'gol.dapple' in domain_lower:
            return ('word_splitting', 'Разделение слова точками')

        # Проверка на разделение дефисом
        if 'gold-apple' in domain_lower:
            return ('word_splitting', 'Разделение слова дефисом')

        # Проверка на пропущенные символы
        if 'golapple' in domain_lower or 'goldaple' in domain_lower or 'goldappl' in domain_lower:
            return ('char_manipulation', 'Пропущенные символы')

        # Проверка на похожее имя (goldapples)
        if 'goldapples' in domain_lower:
            return ('similar_name', 'Похожее имя (goldapples)')

        # Проверка на вхождение target_name в домен
        if 'goldapple' in domain_lower:
            return ('contains_exact_name', f"Содержит имя домена")

        return None


def print_statistics(db_path: str):
    """Вывод статистики базы данных"""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    try:
        # Общее количество
        cursor.execute("SELECT COUNT(*) FROM phishing_domains")
        total = cursor.fetchone()[0]

        # Найдено сегодня
        cursor.execute('''
            SELECT COUNT(*) FROM phishing_domains 
            WHERE date(detection_timestamp) = date('now')
        ''')
        today = cursor.fetchone()[0]

        # По типам фишинга
        cursor.execute("SELECT phishing_type, COUNT(*) FROM phishing_domains GROUP BY phishing_type")
        by_type = dict(cursor.fetchall())

        # По уровню серьезности
        cursor.execute("SELECT severity, COUNT(*) FROM phishing_domains GROUP BY severity")
        by_severity = dict(cursor.fetchall())

        # Из последнего импорта
        cursor.execute('''
            SELECT COUNT(*) FROM phishing_domains 
            WHERE notes LIKE '%Импортировано из CSV%'
        ''')
        csv_imported = cursor.fetchone()[0]

        print(f"\n{'=' * 80}")
        print("📊 СТАТИСТИКА БАЗЫ ДАННЫХ")
        print(f"{'=' * 80}")
        print(f"Всего доменов в базе: {total}")
        print(f"Добавлено сегодня: {today}")
        print(f"Импортировано из CSV: {csv_imported}")

        if by_severity:
            print(f"\nПо уровню угрозы:")
            severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
            for severity in severity_order:
                if severity in by_severity:
                    count = by_severity[severity]
                    bar_length = min(int(count / max(1, total) * 20), 20)
                    bar = '█' * bar_length
                    print(f"  {severity:<10} {bar:<20} ({count})")

        if by_type:
            print(f"\nПо типам фишинга:")
            for ptype, count in sorted(by_type.items(), key=lambda x: x[1], reverse=True)[:10]:
                print(f"  {ptype:<25} {count}")

    except Exception as e:
        logger.error(f"Ошибка при получении статистики: {e}")
    finally:
        conn.close()


def process_domains_batch(importer: CSVImporter, domains_data: List[Dict],
                          search_crt: bool = True, max_workers: int = 10) -> Dict[str, Any]:
    """Обрабатывает домены пакетно"""
    results = {
        'total': len(domains_data),
        'saved': 0,
        'skipped': 0,
        'errors': 0,
        'skipped_existing': 0,
        'skipped_not_phishing': 0,
        'details': {}
    }

    def process_single_domain(domain_data: Dict) -> Tuple[str, bool, str]:
        """Обрабатывает один домен"""
        try:
            domain = domain_data['domain']

            # Ищем информацию на crt.sh если нужно
            crt_info = None
            if search_crt:
                crt_info = importer.search_domain_on_crtsh(domain)
                # Небольшая задержка чтобы не перегружать сервер
                time.sleep(0.3)

            # Сохраняем домен
            saved, message = importer.save_domain(domain_data, crt_info)

            return domain, saved, message

        except Exception as e:
            logger.error(f"Ошибка обработки домена {domain_data.get('domain', 'unknown')}: {e}")
            return domain_data['domain'], False, f"Ошибка обработки: {e}"

    print(f"Обрабатываю {len(domains_data)} доменов...")

    # Обрабатываем домены с использованием пула потоков
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        # Запускаем обработку доменов
        future_to_domain = {
            executor.submit(process_single_domain, domain_data): domain_data
            for domain_data in domains_data
        }

        # Собираем результаты
        completed = 0
        start_time = time.time()

        for future in concurrent.futures.as_completed(future_to_domain):
            domain_data = future_to_domain[future]
            try:
                domain, saved, message = future.result()

                results['details'][domain] = {
                    'saved': saved,
                    'message': message,
                    'type': domain_data.get('type_code', ''),
                    'ld': domain_data.get('ld_score', ''),
                    'row': domain_data.get('row_number', '')
                }

                if saved:
                    results['saved'] += 1
                    print(f"  ✓ {domain}")
                else:
                    results['skipped'] += 1
                    if "уже существует" in message.lower():
                        results['skipped_existing'] += 1
                    elif "не является фишинговым" in message.lower():
                        results['skipped_not_phishing'] += 1
                    print(f"  ✗ {domain}")

                completed += 1

                # Показываем прогресс каждые 10 записей
                if completed % 10 == 0:
                    elapsed = time.time() - start_time
                    remaining = (elapsed / completed) * (len(domains_data) - completed)
                    print(f"  Прогресс: {completed}/{len(domains_data)} ({completed / len(domains_data) * 100:.1f}%)")
                    print(f"  Время: {elapsed:.1f}с, осталось: {remaining:.1f}с")

            except Exception as e:
                results['errors'] += 1
                domain_name = domain_data.get('domain', 'unknown')
                results['details'][domain_name] = {
                    'saved': False,
                    'message': f"Ошибка: {e}"
                }
                print(f"  ✗ Ошибка: {domain_name}")

    return results


def print_detailed_results(results: Dict):
    """Выводит детальные результаты импорта"""
    print(f"\n{'=' * 80}")
    print("📋 ДЕТАЛЬНЫЕ РЕЗУЛЬТАТЫ ИМПОРТА")
    print(f"{'=' * 80}")

    # Группируем по типу
    by_type = {}
    for domain, info in results['details'].items():
        domain_type = info.get('type', 'UNKNOWN')
        if domain_type not in by_type:
            by_type[domain_type] = {'total': 0, 'saved': 0}
        by_type[domain_type]['total'] += 1
        if info['saved']:
            by_type[domain_type]['saved'] += 1

    if by_type:
        print("\nПо типам доменов:")
        print(f"{'Тип':<6} {'Сохранено':<10} {'Всего':<8} {'%':<6}")
        print("-" * 30)
        for domain_type, stats in sorted(by_type.items()):
            saved_pct = (stats['saved'] / stats['total'] * 100) if stats['total'] > 0 else 0
            print(f"{domain_type:<6} {stats['saved']:<10} {stats['total']:<8} {saved_pct:5.1f}%")

    # Показываем причины пропуска
    if results['skipped'] > 0:
        print(f"\nПричины пропуска доменов:")

        reasons = {}
        for domain, info in results['details'].items():
            if not info['saved']:
                reason = info['message']
                # Группируем похожие причины
                if "уже существует" in reason.lower():
                    reason = "Уже существует в БД"
                elif "не является фишинговым" in reason.lower():
                    reason = "Не является фишинговым"
                elif "ошибка" in reason.lower():
                    reason = "Ошибка обработки"
                elif "дубликат" in reason.lower():
                    reason = "Дубликат (многопоточность)"

                reasons[reason] = reasons.get(reason, 0) + 1

        for reason, count in sorted(reasons.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {reason}: {count}")


def export_results(results: Dict, source_file: str):
    """Экспортирует результаты в файл"""
    try:
        # Создаем имя файла для экспорта
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = os.path.splitext(os.path.basename(source_file))[0]
        export_file = f"import_results_{base_name}_{timestamp}.csv"

        with open(export_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)

            # Заголовок
            writer.writerow(['Domain', 'Type', 'LD', 'Row', 'Status', 'Message', 'Timestamp'])

            # Данные
            for domain, info in results['details'].items():
                status = 'SAVED' if info['saved'] else 'SKIPPED'
                writer.writerow([
                    domain,
                    info.get('type', ''),
                    info.get('ld', ''),
                    info.get('row', ''),
                    status,
                    info['message'],
                    datetime.now().isoformat()
                ])

        print(f"✅ Результаты экспортированы в: {export_file}")

        # Создаем отдельный файл с сохраненными доменами
        saved_file = f"saved_domains_{base_name}_{timestamp}.txt"
        saved_domains = [d for d, info in results['details'].items() if info['saved']]

        with open(saved_file, 'w', encoding='utf-8') as f:
            for domain in sorted(saved_domains):
                f.write(f"{domain}\n")

        print(f"✅ Список сохраненных доменов: {saved_file}")

        # Создаем файл с пропущенными доменами
        skipped_file = f"skipped_domains_{base_name}_{timestamp}.txt"
        skipped_domains = [d for d, info in results['details'].items() if not info['saved']]

        with open(skipped_file, 'w', encoding='utf-8') as f:
            for domain in sorted(skipped_domains):
                info = results['details'][domain]
                f.write(f"{domain} | {info.get('message', '')}\n")

        print(f"✅ Список пропущенных доменов: {skipped_file}")

    except Exception as e:
        print(f"❌ Ошибка при экспорте результатов: {e}")


def main():
    """Основная функция"""
    print("📥 CSV Импортёр фишинговых доменов")
    print("🔍 Формат: LD,TYPE,TYPO (домен в третьей колонке)")
    print("💾 Сохранение в базу данных phishing_domains.db")
    print("⏎ Нажмите Ctrl+C для остановки\n")

    # Запрашиваем путь к файлу
    default_file = "test.txt"
    file_path = input(f"Введите путь к CSV файлу (по умолчанию: {default_file}): ").strip()

    if not file_path:
        file_path = default_file

    # Проверяем существование файла
    if not os.path.exists(file_path):
        print(f"\n❌ Файл не найден: {file_path}")
        print(f"Пожалуйста, создайте файл в формате CSV с колонками: LD,TYPE,TYPO")
        return

    # Спрашиваем про поиск на crt.sh
    search_crt_input = input("Искать информацию о сертификатах на crt.sh? (y/N, по умолчанию: y): ").strip().lower()
    search_crt = search_crt_input != 'n' and search_crt_input != 'no'

    # Спрашиваем про многопоточность
    try:
        max_workers = int(input("Сколько потоков использовать для обработки? (1-5, по умолчанию: 2): ") or 2)
        max_workers = max(1, min(max_workers, 5))
    except ValueError:
        max_workers = 2
        print(f"Используется значение по умолчанию: {max_workers}")

    # Инициализируем импортёр
    try:
        importer = CSVImporter()
    except Exception as e:
        print(f"\n❌ Ошибка инициализации: {e}")
        return

    # Показываем текущую статистику
    print_statistics(importer.db_path)

    # Загружаем домены из файла
    print(f"\n{'=' * 80}")
    print(f"📄 ЗАГРУЗКА ДОМЕНОВ ИЗ CSV ФАЙЛА")
    print(f"{'=' * 80}")

    domains_data = importer.load_domains_from_csv(file_path)

    if not domains_data:
        print("❌ Не удалось загрузить домены из файла")
        print("Убедитесь, что файл имеет формат: LD,TYPE,TYPO")
        print("Пример:")
        print("  LD,TYPE,TYPO")
        print("  1,SPS,goldapples.ru")
        print("  1,DI,golda.pple.ru")
        return

    print(f"Загружено {len(domains_data)} доменов")

    # Анализируем типы доменов
    type_counts = {}
    for data in domains_data:
        domain_type = data.get('type_code', 'UNKNOWN')
        type_counts[domain_type] = type_counts.get(domain_type, 0) + 1

    print("\nРаспределение по типам:")
    print(f"{'Тип':<6} {'Кол-во':<8} {'%':<6}")
    print("-" * 20)
    for domain_type, count in sorted(type_counts.items()):
        percentage = (count / len(domains_data)) * 100
        print(f"{domain_type:<6} {count:<8} {percentage:5.1f}%")

    # Показываем примеры
    print("\nПримеры загруженных доменов:")
    for i, data in enumerate(domains_data[:5]):
        print(f"  {i + 1:2}. {data['domain']:<40} [{data.get('type_code', '')}]")

    if len(domains_data) > 5:
        print(f"  ... и еще {len(domains_data) - 5} доменов")

    # Спрашиваем подтверждение
    confirm = input(f"\nПродолжить обработку {len(domains_data)} доменов? (y/N): ").strip().lower()

    if confirm not in ['y', 'yes', 'да']:
        print("Импорт отменен")
        return

    # Обрабатываем домены
    print(f"\n{'=' * 80}")
    print("🔄 ОБРАБОТКА ДОМЕНОВ")
    print(f"{'=' * 80}")

    if search_crt:
        print("🔍 Поиск информации на crt.sh... (это может занять время)")
        print("⚠️  Задержка 0.3с между запросами для избежания блокировки")
    else:
        print("⚠️  Поиск на crt.sh отключен")

    print(f"🧵 Используется потоков: {max_workers}")
    print(f"⏳ Обработка...\n")

    start_time = time.time()
    results = process_domains_batch(importer, domains_data, search_crt, max_workers)
    elapsed_time = time.time() - start_time

    # Выводим итоги
    print(f"\n{'=' * 80}")
    print("🎯 ИТОГИ ИМПОРТА")
    print(f"{'=' * 80}")
    print(f"Обработано доменов: {results['total']}")
    print(f"Успешно сохранено: {results['saved']}")
    print(f"Пропущено (всего): {results['skipped']}")
    print(f"  - уже существовали: {results['skipped_existing']}")
    print(f"  - не фишинговые: {results['skipped_not_phishing']}")
    print(f"  - другие причины: {results['skipped'] - results['skipped_existing'] - results['skipped_not_phishing']}")
    print(f"Ошибок: {results['errors']}")
    print(f"Время выполнения: {elapsed_time:.1f} секунд")
    if results['total'] > 0:
        print(f"Среднее время на домен: {elapsed_time / results['total']:.2f} сек")

    # Детальная статистика
    print_detailed_results(results)

    # Показываем обновленную статистику
    print_statistics(importer.db_path)

    # Предлагаем экспортировать результаты
    if results['saved'] > 0:
        if input("\nЭкспортировать результаты в файл? (y/N): ").strip().lower() == 'y':
            export_results(results, file_path)

    print(f"\n💾 База данных: {importer.db_path}")
    print(f"📝 Логи: csv_importer.log")
    print(f"📂 Скриншоты: screenshots/")


if __name__ == "__main__":
    # Проверяем наличие необходимых библиотек
    try:
        import requests
    except ImportError:
        print("Ошибка: Не установлена библиотека requests")
        print("Установите её командой: pip install requests")
        sys.exit(1)

    try:
        main()
    except KeyboardInterrupt:
        print("\n\nИмпорт прерван пользователем")
    except Exception as e:
        print(f"\nКритическая ошибка: {e}")
        import traceback

        print(traceback.format_exc())