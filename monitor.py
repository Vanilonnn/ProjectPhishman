#!/usr/bin/env python3
"""
Мониторинг фишинговых SSL/TLS сертификатов, похожих на goldapple.ru
Интеграция с существующей базой данных
"""
import certstream
import json
import re
import sqlite3
from datetime import datetime, timezone
import sys
from urllib.parse import urlparse
import logging
from typing import List, Tuple, Optional, Dict, Any
import os
import time

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('phishing_monitor.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)


class PhishingDomainDetector:
    """Класс для обнаружения фишинговых доменов"""

    def __init__(self, target_domain: str = "goldapple.ru"):
        self.target_domain = target_domain.lower()
        self.target_name = self.target_domain.split('.')[0]  # goldapple
        self.target_tld = self.target_domain.split('.')[1]  # ru

        # Регулярные выражения для различных типов фишинга
        self.patterns = {
            # 1. Тайпсквоттинг (замена символов)
            'typosquatting': [
                re.compile(r'go[li]dapple', re.IGNORECASE),
                re.compile(r'go1dapple', re.IGNORECASE),
                re.compile(r'goldapp1e', re.IGNORECASE),
                re.compile(r'go1dapp1e', re.IGNORECASE),
                re.compile(r'g0ldapple', re.IGNORECASE),
                re.compile(r'goldapp\|e', re.IGNORECASE),
                re.compile(r'go[d]apple', re.IGNORECASE),
            ],

            # 2. Дополнительные символы
            'extra_chars': [
                re.compile(r'goldapple[-\w]*\.', re.IGNORECASE),
                re.compile(r'[\w-]*goldapple\.', re.IGNORECASE),
                re.compile(r'gold[-_]?apple', re.IGNORECASE),
                re.compile(r'go[-_]?ld[-_]?apple', re.IGNORECASE),
            ],

            # 3. Пропущенные/добавленные символы
            'char_manipulation': [
                re.compile(r'goldaple', re.IGNORECASE),
                re.compile(r'golapple', re.IGNORECASE),
                re.compile(r'godapple', re.IGNORECASE),
                re.compile(r'goldapplee', re.IGNORECASE),
                re.compile(r'ggoldapple', re.IGNORECASE),
                re.compile(r'goldapp', re.IGNORECASE),
                re.compile(r'goldap', re.IGNORECASE),
            ],

            # 4. Омонимы (похожее звучание)
            'homoglyphs': [
                re.compile(r'goIdappIe', re.IGNORECASE),
                re.compile(r'goidapple', re.IGNORECASE),
                re.compile(r'goidappie', re.IGNORECASE),
            ],

            # 5. Разделение слова
            'word_splitting': [
                re.compile(r'gold-apple', re.IGNORECASE),
                re.compile(r'gold_apple', re.IGNORECASE),
                re.compile(r'gold\.apple', re.IGNORECASE),
            ],

            # 6. Комбинации с другими словами
            'combinations': [
                re.compile(r'mygoldapple', re.IGNORECASE),
                re.compile(r'goldappleshop', re.IGNORECASE),
                re.compile(r'goldapplestore', re.IGNORECASE),
                re.compile(r'goldappleonline', re.IGNORECASE),
                re.compile(r'goldapplemarket', re.IGNORECASE),
                re.compile(r'goldapplesale', re.IGNORECASE),
                re.compile(r'goldapplediscount', re.IGNORECASE),
                re.compile(r'goldapplepromo', re.IGNORECASE),
                re.compile(r'goldappleofficial', re.IGNORECASE),
                re.compile(r'goldapplesecure', re.IGNORECASE),
                re.compile(r'goldapplelogin', re.IGNORECASE),
                re.compile(r'goldappleaccount', re.IGNORECASE),
                re.compile(r'goldapplepay', re.IGNORECASE),
                re.compile(r'goldapplebuy', re.IGNORECASE),
            ],

            # 7. Разные TLD с тем же именем
            'different_tld': [
                re.compile(r'goldapple\.(?!ru$)[a-z]{2,}', re.IGNORECASE),
            ],

            # 8. Подмена TLD
            'tld_replacement': [
                re.compile(r'goldapple\.(com|net|org|shop|store|online|site|website|xyz|info|biz|co|me|io)',
                           re.IGNORECASE),
            ],
        }

    def get_phishing_type(self, domain: str, rule_type: str) -> str:
        """Определяет тип фишинга для записи в базу"""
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
            'levenshtein_similar': 'phishing_typosquatting',
            'exact_match_different_tld': 'phishing_exact_tld',
            'contains_exact_name': 'phishing_contains',
        }

        # Проверяем, является ли это поддоменом goldapple.*.tld
        if self.is_goldapple_nested(domain):
            return 'phishing_subdomain'

        return type_mapping.get(rule_type, 'phishing_generic')

    def get_severity_level(self, rule_type: str, domain: str) -> str:
        """Определяет уровень серьезности угрозы"""
        # Критические - поддомены и точные совпадения
        if self.is_goldapple_nested(domain) or rule_type in ['exact_match_different_tld', 'nested_goldapple']:
            return 'CRITICAL'

        # Высокий - тайпсквоттинг и подмена TLD
        elif rule_type in ['typosquatting', 'homoglyphs', 'tld_replacement']:
            return 'HIGH'

        # Средний - вариации и комбинации
        elif rule_type in ['char_manipulation', 'combinations', 'different_tld']:
            return 'MEDIUM'

        # Низкий - остальные
        else:
            return 'LOW'

    def extract_subdomain_part(self, domain: str) -> str:
        """Извлекает часть поддомена (например, 'login' из login.goldapple.msk.ru)"""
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
        """Генерирует поисковый паттерн для БД"""
        # Ищем goldapple в домене
        parts = domain.split('.')

        for i, part in enumerate(parts):
            if 'goldapple' in part.lower():
                # Создаем паттерн вида goldapple.* или *.goldapple.*
                if i > 0:
                    # Есть что-то перед goldapple
                    return f"%.goldapple.%"
                else:
                    # goldapple в начале
                    return f"goldapple.%"

        return f"%goldapple%"

    def is_our_subdomain(self, domain: str) -> bool:
        """Проверяет, является ли домен поддоменом goldapple.ru"""
        return domain.endswith(f".{self.target_domain}")

    def is_goldapple_nested(self, domain: str) -> bool:
        """Проверяет домены типа goldapple.*.tld"""
        parts = domain.lower().split('.')

        if len(parts) < 3:
            return False

        # Ищем goldapple в предпоследних компонентах
        for i in range(len(parts) - 2):
            if 'goldapple' in parts[i]:
                return True

        return False

    def check_similarity(self, domain: str) -> Optional[Tuple[str, str]]:
        """
        Проверяет домен на сходство с target_domain
        Возвращает (правило, описание) если найден фишинг, иначе None
        """
        # Пропускаем наши поддомены (например, shop.goldapple.ru)
        if self.is_our_subdomain(domain):
            return None

        domain_lower = domain.lower()

        # 1. Проверка на goldapple.*.tld (например, goldapple.shop.ru)
        if self.is_goldapple_nested(domain_lower):
            parts = domain_lower.split('.')
            goldapple_idx = -1

            # Находим индекс компонента с goldapple
            for i, part in enumerate(parts):
                if 'goldapple' in part:
                    goldapple_idx = i
                    break

            if goldapple_idx != -1 and goldapple_idx < len(parts) - 1:
                middle_part = parts[goldapple_idx + 1]
                return ('nested_goldapple',
                        f"Вложенный домен: goldapple в позиции {goldapple_idx}, следующий компонент: {middle_part}")

        # 2. Точное совпадение имени (но другой TLD)
        if self.target_name in domain_lower:
            # Проверяем, является ли это точным именем домена (без поддоменов)
            if domain_lower.count('.') == 1:  # только домен и TLD
                name_part = domain_lower.split('.')[0]
                if name_part == self.target_name:
                    tld = domain.split('.')[-1]
                    if tld.lower() != self.target_tld:
                        return ('exact_match_different_tld',
                                f"Точное совпадение имени, но другой TLD: .{tld}")

        # 3. Проверка по регулярным выражениям
        for rule_type, patterns in self.patterns.items():
            for pattern in patterns:
                if pattern.search(domain_lower):
                    return (rule_type,
                            f"Найдено по правилу: {rule_type} - {domain}")

        # 4. Проверка на вхождение target_name в домен
        if self.target_name in domain_lower and len(domain_lower) > len(self.target_name):
            # Ищем границы слова
            pattern = re.compile(r'\b' + re.escape(self.target_name) + r'\b', re.IGNORECASE)
            if pattern.search(domain_lower):
                if not self.is_our_subdomain(domain_lower):
                    return ('contains_exact_name',
                            f"Содержит точное имя домена: {domain_lower}")

        # 5. Специальная проверка для goldapple в поддоменах
        parts = domain_lower.split('.')
        for i, part in enumerate(parts[:-1]):  # исключаем TLD
            if 'goldapple' in part and i < len(parts) - 2:
                return ('goldapple_in_subdomain',
                        f"Goldapple найдено в компоненте домена: {part}")

        return None


def parse_certificate_dates(cert_data: Dict[str, Any]) -> tuple:
    """Парсит даты из сертификата"""
    try:
        # Пробуем разные варианты извлечения дат
        not_before = cert_data.get('not_before')
        not_after = cert_data.get('not_after')

        # Если даты в Unix timestamp формате
        if isinstance(not_before, (int, float)) and not_before > 1000000000:
            not_before = datetime.fromtimestamp(not_before, tz=timezone.utc).isoformat()

        if isinstance(not_after, (int, float)) and not_after > 1000000000:
            not_after = datetime.fromtimestamp(not_after, tz=timezone.utc).isoformat()

        # Если даты в строковом формате, оставляем как есть
        if not_before and isinstance(not_before, str):
            # Убираем лишние пробелы и приводим к стандартному формату
            not_before = not_before.strip()
            # Если есть форматы типа "2025-02-05T09:17:38" или "2025-02-05 09:17:38"
            not_before = not_before.replace(' ', 'T')

        if not_after and isinstance(not_after, str):
            not_after = not_after.strip()
            not_after = not_after.replace(' ', 'T')

        return not_before, not_after

    except Exception as e:
        logger.warning(f"Ошибка при парсинге дат сертификата: {e}")
        return None, None


def get_issuer_info(cert_data: Dict[str, Any]) -> str:
    """Извлекает информацию об издателе из сертификата"""
    try:
        issuer = cert_data.get('issuer', {})

        if not issuer:
            return ""

        issuer_parts = []

        # Проверяем разные возможные форматы
        if isinstance(issuer, dict):
            if 'C' in issuer and issuer['C']:
                issuer_parts.append(f"C={issuer['C']}")
            if 'O' in issuer and issuer['O']:
                issuer_parts.append(f"O={issuer['O']}")
            if 'CN' in issuer and issuer['CN']:
                issuer_parts.append(f"CN={issuer['CN']}")
            if 'L' in issuer and issuer['L']:
                issuer_parts.append(f"L={issuer['L']}")
            if 'ST' in issuer and issuer['ST']:
                issuer_parts.append(f"ST={issuer['ST']}")
        elif isinstance(issuer, str):
            # Если issuer уже в строковом формате
            return issuer

        if issuer_parts:
            return ", ".join(issuer_parts)
        else:
            return ""

    except Exception as e:
        logger.warning(f"Ошибка при извлечении информации об издателе: {e}")
        return ""


class CertificateDatabase:
    """Класс для работы с базой данных фишинговых доменов"""

    def __init__(self, db_path: str = "phishing_domains.db"):
        self.db_path = db_path
        self.screenshot_dir = "screenshots"
        self.create_screenshot_dir()
        self.init_database()

    def create_screenshot_dir(self):
        """Создает директорию для скриншотов"""
        if not os.path.exists(self.screenshot_dir):
            os.makedirs(self.screenshot_dir)
            logger.info(f"Создана директория для скриншотов: {self.screenshot_dir}")

    def init_database(self):
        """Инициализация базы данных с нужной структурой"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Сначала проверяем, существует ли таблица
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='phishing_domains'")
            table_exists = cursor.fetchone()

            if not table_exists:
                # Создание основной таблицы (соответствует вашей структуре)
                cursor.execute('''
                    CREATE TABLE phishing_domains (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        phishing_domain TEXT NOT NULL UNIQUE,
                        target_domain TEXT NOT NULL,
                        phishing_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        detection_timestamp TIMESTAMP NOT NULL,
                        certificate_start TEXT,
                        certificate_end TEXT,
                        issuer TEXT,
                        certificate_info TEXT,
                        search_pattern TEXT,
                        subdomain_part TEXT,
                        is_verified INTEGER DEFAULT 0,
                        false_positive INTEGER DEFAULT 0,
                        verification_date TEXT,
                        verified_by INTEGER,
                        notes TEXT,
                        tags TEXT,
                        screenshot_path TEXT,
                        screenshot_taken INTEGER DEFAULT 0,
                        screenshot_timestamp TEXT,
                        http_status INTEGER,
                        html_title TEXT,
                        meta_description TEXT,
                        last_checked TIMESTAMP,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                logger.info(f"Таблица phishing_domains создана")

            # Проверяем существование колонок и создаем индексы
            self.create_indexes(cursor)

            conn.commit()
            logger.info(f"База данных инициализирована: {self.db_path}")

        except Exception as e:
            logger.error(f"Ошибка при инициализации БД: {e}")
            raise
        finally:
            conn.close()

    def create_indexes(self, cursor):
        """Создает индексы для таблицы"""
        try:
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_phishing_domain ON phishing_domains(phishing_domain)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_target_domain ON phishing_domains(target_domain)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_phishing_type ON phishing_domains(phishing_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_severity ON phishing_domains(severity)')
            cursor.execute(
                'CREATE INDEX IF NOT EXISTS idx_detection_timestamp ON phishing_domains(detection_timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_is_verified ON phishing_domains(is_verified)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_search_pattern ON phishing_domains(search_pattern)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_screenshot_taken ON phishing_domains(screenshot_taken)')
            logger.info("Индексы созданы/проверены")
        except Exception as e:
            logger.warning(f"Ошибка при создании индексов: {e}")

    def save_phishing_domain(self, domain: str, target_domain: str, detector: PhishingDomainDetector,
                             cert_data: Dict[str, Any], rule_info: Tuple[str, str]) -> bool:
        """Сохраняет обнаруженный фишинговый домен в базу"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Определяем тип фишинга и уровень серьезности
            phishing_type = detector.get_phishing_type(domain, rule_info[0])
            severity = detector.get_severity_level(rule_info[0], domain)

            # Извлекаем часть поддомена
            subdomain_part = detector.extract_subdomain_part(domain)

            # Генерируем поисковый паттерн
            search_pattern = detector.generate_search_pattern(domain)

            # Парсим даты сертификата
            not_before, not_after = parse_certificate_dates(cert_data)

            # Получаем информацию об издателе
            issuer = get_issuer_info(cert_data)

            # Подготавливаем полные данные сертификата для certificate_info
            cert_info = {
                "issuer_ca_id": cert_data.get('issuer_ca_id'),
                "issuer_name": issuer,
                "common_name": cert_data.get('common_name', domain),
                "name_value": domain,
                "id": cert_data.get('cert_id'),
                "entry_timestamp": datetime.now(timezone.utc).isoformat(),
                "not_before": not_before,
                "not_after": not_after,
                "serial_number": cert_data.get('serial_number', ''),
                "result_count": len(cert_data.get('all_domains', []))
            }

            # Генерируем путь для скриншота
            screenshot_filename = f"{domain.replace('.', '_').replace('-', '_')}.png"
            screenshot_path = os.path.join(self.screenshot_dir, screenshot_filename)

            # Проверяем, существует ли уже домен
            cursor.execute('SELECT id FROM phishing_domains WHERE phishing_domain = ?', (domain,))
            existing = cursor.fetchone()

            if existing:
                logger.debug(f"Домен уже существует в БД: {domain}")
                # Обновляем last_checked
                cursor.execute('''
                    UPDATE phishing_domains 
                    SET last_checked = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE phishing_domain = ?
                ''', (datetime.now(timezone.utc).isoformat(), domain))
                conn.commit()
                return False

            # Вставляем новую запись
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
                target_domain,  # target_domain
                phishing_type,  # phishing_type
                severity,  # severity
                datetime.now(timezone.utc).isoformat(),  # detection_timestamp
                not_before,  # certificate_start
                not_after,  # certificate_end
                issuer,  # issuer
                json.dumps(cert_info),  # certificate_info (JSON)
                search_pattern,  # search_pattern
                subdomain_part,  # subdomain_part
                0,  # is_verified
                0,  # false_positive
                None,  # verification_date
                None,  # verified_by
                rule_info[1],  # notes (описание правила)
                '',  # tags
                screenshot_path,  # screenshot_path
                0,  # screenshot_taken (0 = не сделан)
                None,  # screenshot_timestamp
                None,  # http_status
                None,  # html_title
                None,  # meta_description
                datetime.now(timezone.utc).isoformat()  # last_checked
            ))

            conn.commit()
            logger.info(f"Сохранен новый фишинговый домен: {domain}")

            # Выводим детальную информацию для отладки
            logger.debug(f"Детали сертификата для {domain}:")
            logger.debug(f"  Не раньше: {not_before}")
            logger.debug(f"  Не позже: {not_after}")
            logger.debug(f"  Издатель: {issuer}")

            return True

        except sqlite3.IntegrityError as e:
            logger.warning(f"Ошибка целостности для {domain}: {e}")
            return False
        except Exception as e:
            logger.error(f"Ошибка при сохранении домена {domain}: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False
        finally:
            conn.close()

    def update_screenshot_info(self, domain: str, screenshot_path: str, http_status: int = None,
                               html_title: str = None, meta_description: str = None):
        """Обновляет информацию о скриншоте"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                UPDATE phishing_domains 
                SET screenshot_path = ?,
                    screenshot_taken = 1,
                    screenshot_timestamp = ?,
                    http_status = ?,
                    html_title = ?,
                    meta_description = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE phishing_domain = ?
            ''', (
                screenshot_path,
                datetime.now(timezone.utc).isoformat(),
                http_status,
                html_title,
                meta_description,
                domain
            ))

            conn.commit()
            logger.info(f"Обновлена информация о скриншоте для: {domain}")

        except Exception as e:
            logger.error(f"Ошибка при обновлении скриншота для {domain}: {e}")
        finally:
            conn.close()

    def mark_as_verified(self, domain: str, verified_by: int = 1, notes: str = ""):
        """Отметить домен как проверенный"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                UPDATE phishing_domains 
                SET is_verified = 1,
                    verification_date = ?,
                    verified_by = ?,
                    notes = CASE WHEN notes IS NULL OR notes = '' THEN ? ELSE notes || '; ' || ? END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE phishing_domain = ?
            ''', (
                datetime.now(timezone.utc).isoformat(),
                verified_by,
                notes,
                notes,
                domain
            ))

            conn.commit()
            logger.info(f"Домен отмечен как проверенный: {domain}")

        except Exception as e:
            logger.error(f"Ошибка при отметке домена как проверенного: {domain}: {e}")
        finally:
            conn.close()

    def mark_as_false_positive(self, domain: str):
        """Отметить домен как ложное срабатывание"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute('''
                UPDATE phishing_domains 
                SET false_positive = 1,
                    is_verified = 1,
                    verification_date = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE phishing_domain = ?
            ''', (datetime.now(timezone.utc).isoformat(), domain))

            conn.commit()
            logger.info(f"Домен отмечен как ложное срабатывание: {domain}")

        except Exception as e:
            logger.error(f"Ошибка при отметке домена как ложного срабатывания: {domain}: {e}")
        finally:
            conn.close()

    def get_unverified_domains(self, limit: int = 100) -> List[Dict]:
        """Получить список непроверенных доменов"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('''
            SELECT phishing_domain, phishing_type, severity, detection_timestamp,
                   certificate_start, certificate_end, issuer, notes
            FROM phishing_domains 
            WHERE is_verified = 0 AND false_positive = 0
            ORDER BY 
                CASE severity 
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END,
                detection_timestamp DESC
            LIMIT ?
        ''', (limit,))

        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return results

    def get_domains_without_screenshot(self, limit: int = 50) -> List[Dict]:
        """Получить список доменов без скриншотов"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('''
            SELECT phishing_domain, phishing_type, severity, detection_timestamp
            FROM phishing_domains 
            WHERE screenshot_taken = 0 
            ORDER BY detection_timestamp DESC
            LIMIT ?
        ''', (limit,))

        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return results

    def get_statistics(self) -> Dict[str, Any]:
        """Получить статистику по базе данных"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        stats = {}

        try:
            # Проверяем, существует ли таблица
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='phishing_domains'")
            if not cursor.fetchone():
                return stats

            # Общее количество
            cursor.execute("SELECT COUNT(*) FROM phishing_domains")
            stats['total'] = cursor.fetchone()[0]

            # По типам фишинга
            cursor.execute("SELECT phishing_type, COUNT(*) FROM phishing_domains GROUP BY phishing_type")
            stats['by_type'] = dict(cursor.fetchall())

            # По уровню серьезности
            cursor.execute("SELECT severity, COUNT(*) FROM phishing_domains GROUP BY severity")
            stats['by_severity'] = dict(cursor.fetchall())

            # Непроверенные
            cursor.execute("SELECT COUNT(*) FROM phishing_domains WHERE is_verified = 0")
            stats['unverified'] = cursor.fetchone()[0]

            # Ложные срабатывания
            cursor.execute("SELECT COUNT(*) FROM phishing_domains WHERE false_positive = 1")
            stats['false_positives'] = cursor.fetchone()[0]

            # Со скриншотами
            cursor.execute("SELECT COUNT(*) FROM phishing_domains WHERE screenshot_taken = 1")
            stats['with_screenshots'] = cursor.fetchone()[0]

            # За последние 24 часа
            cursor.execute('''
                SELECT COUNT(*) FROM phishing_domains 
                WHERE datetime(detection_timestamp) > datetime('now', '-24 hours')
            ''')
            stats['last_24h'] = cursor.fetchone()[0]

            # За сегодня
            cursor.execute('''
                SELECT COUNT(*) FROM phishing_domains 
                WHERE date(detection_timestamp) = date('now')
            ''')
            stats['today'] = cursor.fetchone()[0]

            # Самые частые поддомены
            cursor.execute('''
                SELECT subdomain_part, COUNT(*) as count 
                FROM phishing_domains 
                WHERE subdomain_part != '' 
                GROUP BY subdomain_part 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            stats['top_subdomains'] = dict(cursor.fetchall())

        except Exception as e:
            logger.error(f"Ошибка при получении статистики: {e}")
        finally:
            conn.close()

        return stats


def process_certificate(message, detector: PhishingDomainDetector, db: CertificateDatabase):
    """Обработчик новых сертификатов"""
    try:
        if message['message_type'] == "heartbeat":
            return

        if message['message_type'] == "certificate_update":
            cert_info = message['data']
            leaf_cert = cert_info['leaf_cert']
            all_domains = leaf_cert.get('all_domains', [])

            for domain in all_domains:
                # Пропускаем поддомены нашего сайта
                if detector.is_our_subdomain(domain):
                    continue

                # Проверяем на фишинг
                rule_info = detector.check_similarity(domain)

                if rule_info:
                    # Форматируем данные сертификата
                    cert_data = {
                        'domain': domain,
                        'not_before': leaf_cert.get('not_before'),
                        'not_after': leaf_cert.get('not_after'),
                        'issuer': leaf_cert.get('issuer', {}),
                        'subject': leaf_cert.get('subject', {}),
                        'common_name': leaf_cert.get('subject', {}).get('CN', domain),
                        'serial_number': leaf_cert.get('serial_number', ''),
                        'issuer_ca_id': leaf_cert.get('issuer_ca_id'),
                        'cert_id': leaf_cert.get('id'),
                        'all_domains': all_domains
                    }

                    # Сохраняем в базу данных
                    if db.save_phishing_domain(domain, detector.target_domain, detector, cert_data, rule_info):
                        # Выводим информацию
                        print(f"\n{'=' * 80}")
                        print(f"🚨 ФИШИНГОВЫЙ ДОМЕН ОБНАРУЖЕН!")
                        print(f"{'=' * 80}")
                        print(f"Время: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                        print(f"Домен: {domain}")
                        print(f"Тип: {detector.get_phishing_type(domain, rule_info[0])}")
                        print(f"Уровень угрозы: {detector.get_severity_level(rule_info[0], domain)}")
                        print(f"Описание: {rule_info[1]}")

                        # Дополнительная информация
                        subdomain_part = detector.extract_subdomain_part(domain)
                        if subdomain_part:
                            print(f"Поддомен: {subdomain_part}")

                        # Получаем информацию о сертификате
                        not_before, not_after = parse_certificate_dates(cert_data)
                        issuer = get_issuer_info(cert_data)

                        print(f"Издатель сертификата: {issuer}")
                        print(f"Действует с: {not_before or 'N/A'}")
                        print(f"Действует до: {not_after or 'N/A'}")

                        logger.warning(f"Обнаружен фишинговый домен: {domain}")

    except Exception as e:
        logger.error(f"Ошибка при обработке сертификата: {e}")
        import traceback
        logger.debug(traceback.format_exc())


def print_detection_rules(detector: PhishingDomainDetector):
    """Вывод правил обнаружения"""
    print(f"\n{'=' * 80}")
    print("🔍 ПРАВИЛА ОБНАРУЖЕНИЯ ФИШИНГА")
    print(f"{'=' * 80}")

    rules = [
        ("phishing_subdomain", "CRITICAL", "Домены типа admin.goldapple.*.tld, login.goldapple.*.ru"),
        ("phishing_tld", "CRITICAL/HIGH", "goldapple.com, goldapple.net, goldapple.shop"),
        ("phishing_typosquatting", "HIGH", "go1dapple.ru, g0ldapple.ru, goldapp1e.ru"),
        ("phishing_homoglyph", "HIGH", "goIdappIe.ru, goidapple.ru"),
        ("phishing_combination", "MEDIUM", "mygoldapple.ru, goldapple-shop.ru"),
        ("phishing_variant", "MEDIUM", "gold-apple.ru, gold_apple.ru"),
        ("phishing_contains", "LOW", "домены, содержащие 'goldapple' в названии"),
    ]

    for rule_type, severity, description in rules:
        print(f"  • {rule_type:<25} [{severity:<15}] - {description}")


def print_examples(detector: PhishingDomainDetector):
    """Вывод примеров доменов, которые будут обнаружены"""
    print(f"\n{'=' * 80}")
    print("🎯 ПРИМЕРЫ ОБНАРУЖИВАЕМЫХ ДОМЕНОВ")
    print(f"{'=' * 80}")

    examples = [
        ("login.goldapple.msk.ru", "phishing_subdomain", "CRITICAL"),
        ("admin.goldapple.vavadamka1.com", "phishing_subdomain", "CRITICAL"),
        ("goldapple.com", "phishing_tld", "CRITICAL"),
        ("goldapple.shop", "phishing_tld", "HIGH"),
        ("go1dapple.ru", "phishing_typosquatting", "HIGH"),
        ("g0ldapple.ru", "phishing_typosquatting", "HIGH"),
        ("gold-apple.ru", "phishing_variant", "MEDIUM"),
        ("mygoldapple.ru", "phishing_combination", "MEDIUM"),
        ("goldapplestore.ru", "phishing_combination", "MEDIUM"),
    ]

    for domain, expected_type, expected_severity in examples:
        # Проверяем, что домен будет обнаружен
        rule_info = detector.check_similarity(domain)
        if rule_info:
            actual_type = detector.get_phishing_type(domain, rule_info[0])
            actual_severity = detector.get_severity_level(rule_info[0], domain)
            status = "✓" if actual_type == expected_type and actual_severity == expected_severity else "⚠"
            print(f"  {status} {domain:<40} -> {actual_type:<20} [{actual_severity}]")
        else:
            print(f"  ✗ {domain:<40} -> НЕ ОБНАРУЖЕН")


def print_statistics(db: CertificateDatabase):
    """Вывод статистики"""
    stats = db.get_statistics()

    print(f"\n{'=' * 80}")
    print("📊 СТАТИСТИКА БАЗЫ ДАННЫХ")
    print(f"{'=' * 80}")

    if not stats:
        print("База данных пуста или не инициализирована")
        return

    print(f"Всего доменов в базе: {stats.get('total', 0)}")
    print(f"Непроверенных: {stats.get('unverified', 0)}")
    print(f"Ложных срабатываний: {stats.get('false_positives', 0)}")
    print(f"Со скриншотами: {stats.get('with_screenshots', 0)}")
    print(f"Обнаружено за 24ч: {stats.get('last_24h', 0)}")
    print(f"Обнаружено сегодня: {stats.get('today', 0)}")

    if 'by_severity' in stats and stats['by_severity']:
        print(f"\nПо уровню угрозы:")
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        for severity in severity_order:
            if severity in stats['by_severity']:
                count = stats['by_severity'][severity]
                bar_length = min(int(count / max(stats['by_severity'].values()) * 20), 20) if stats[
                    'by_severity'].values() else 0
                bar = '█' * bar_length
                print(f"  {severity:<10} {bar:<20} ({count})")

    if 'by_type' in stats and stats['by_type']:
        print(f"\nПо типам фишинга:")
        for rule_type, count in sorted(stats['by_type'].items(), key=lambda x: x[1], reverse=True)[:10]:
            rule_name = rule_type.replace('_', ' ').title()
            print(f"  {rule_name:<25} {count}")

    if 'top_subdomains' in stats and stats['top_subdomains']:
        print(f"\nСамые частые поддомены:")
        for subdomain, count in sorted(stats['top_subdomains'].items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {subdomain:<15} {count}")


def main():
    """Основная функция"""
    print("🚀 Запуск мониторинга фишинговых SSL/TLS сертификатов...")
    print(f"🎯 Целевой домен: goldapple.ru")
    print("🔍 Поиск похожих доменов для выявления фишинга")
    print("💾 Данные сохраняются в формате вашей БД")
    print("⏎ Нажмите Ctrl+C для остановки\n")

    # Инициализируем детектор и базу данных
    detector = PhishingDomainDetector("goldapple.ru")
    db = CertificateDatabase()

    # Выводим информацию
    print_detection_rules(detector)
    print_examples(detector)
    print_statistics(db)

    try:
        # Подключаемся к CertStream с обработчиком
        print(f"\n{'=' * 80}")
        print("📡 Начинаю мониторинг в реальном времени...")
        print("ℹ️  Сертификаты обрабатываются в фоновом режиме")
        print("ℹ️  Нажмите Ctrl+C для остановки и вывода статистики")
        print(f"{'=' * 80}\n")

        # Обновляем статистику каждые 60 секунд
        last_stats_time = time.time()

        def callback(message, context):
            nonlocal last_stats_time
            process_certificate(message, detector, db)

            # Периодически выводим статистику
            current_time = time.time()
            if current_time - last_stats_time > 60:
                print_statistics(db)
                last_stats_time = current_time

        certstream.listen_for_events(
            callback,
            url='ws://localhost:8080/full-stream'
        )

    except KeyboardInterrupt:
        print("\n\n" + "=" * 80)
        print("✅ Мониторинг остановлен пользователем")
        print("=" * 80)

        # Выводим финальную статистику
        print_statistics(db)

        # Выводим список непроверенных доменов
        unverified = db.get_unverified_domains(20)
        if unverified:
            print(f"\n📋 Последние непроверенные домены ({len(unverified)}):")
            severity_icons = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}

            for i, cert in enumerate(unverified, 1):
                icon = severity_icons.get(cert['severity'], '⚪')
                time_str = cert['detection_timestamp'][:19].replace('T', ' ') if cert['detection_timestamp'] else 'N/A'
                print(f"  {i:2}. {icon} {cert['phishing_domain']:45}")
                print(f"       Тип: {cert['phishing_type']:<20} Уровень: {cert['severity']}")
                print(f"       Обнаружен: {time_str}")

                # Показываем информацию о сертификате
                if cert['certificate_start']:
                    print(f"       Сертификат: {cert['certificate_start'][:10]} - {cert['certificate_end'][:10]}")
                if cert['issuer']:
                    print(f"       Издатель: {cert['issuer'][:50]}...")

                if cert['notes']:
                    print(f"       Примечание: {cert['notes'][:50]}...")

        # Выводим домены без скриншотов
        no_screenshots = db.get_domains_without_screenshot(10)
        if no_screenshots:
            print(f"\n📷 Домены без скриншотов ({len(no_screenshots)}):")
            for i, domain in enumerate(no_screenshots, 1):
                print(f"  {i:2}. {domain['phishing_domain']}")

        print(f"\n💾 База данных: {db.db_path}")
        print(f"📸 Скриншоты: {db.screenshot_dir}")
        print(f"📝 Логи: phishing_monitor.log")

        sys.exit(0)

    except Exception as e:
        logger.error(f"Критическая ошибка: {e}")
        import traceback
        logger.error(traceback.format_exc())
        sys.exit(1)


if __name__ == "__main__":
    # Проверяем наличие необходимых библиотек
    try:
        import certstream
    except ImportError:
        print("Ошибка: Не установлена библиотека certstream")
        print("Установите её командой: pip install certstream")
        sys.exit(1)

    main()