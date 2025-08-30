import sys
import socket
import ipaddress
import concurrent.futures
from requests import get, exceptions
import urllib3
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QHBoxLayout, QTextEdit, QLineEdit, QPushButton,
                             QLabel, QProgressBar, QGroupBox, QScrollArea,
                             QFormLayout, QCheckBox, QSpinBox, QSplitter)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QTextCursor

# Отключаем предупреждения о небезопасных HTTPS-запросах
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ScannerThread(QThread):
    progress_signal = pyqtSignal(int, int)
    result_signal = pyqtSignal(str, dict)
    log_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(int)

    def __init__(self, network, ports, paths, credentials):
        super().__init__()
        self.network = network
        self.ports = ports
        self.paths = paths
        self.credentials = credentials
        self.running = True

    def run(self):
        try:
            ips = list(ipaddress.IPv4Network(self.network))
            total_ips = len(ips)
            found_cameras = 0

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
                future_to_ip = {
                    executor.submit(
                        self.scan_camera,
                        ip,
                        self.ports,
                        self.paths,
                        self.credentials
                    ): ip for ip in ips
                }

                for i, future in enumerate(concurrent.futures.as_completed(future_to_ip)):
                    if not self.running:
                        break

                    ip = future_to_ip[future]
                    self.progress_signal.emit(i + 1, total_ips)

                    try:
                        result = future.result()
                        if result:
                            found_cameras += 1
                            self.result_signal.emit(str(ip), result)
                            self.log_signal.emit(f"[+] Найдена камера: {ip}")
                    except Exception as e:
                        self.log_signal.emit(f"[-] Ошибка при сканировании {ip}: {e}")

            self.finished_signal.emit(found_cameras)

        except Exception as e:
            self.log_signal.emit(f"[-] Критическая ошибка: {e}")

    def stop(self):
        self.running = False

    def scan_ip(self, ip, port, timeout=2):
        """Проверяет, открыт ли порт на указанном IP-адресе."""
        if not self.running:
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((str(ip), port))
                return result == 0
        except socket.error:
            return False

    def check_camera_http(self, ip, port, paths, timeout=3):
        """Проверяет, работает ли на порту HTTP-сервис."""
        if not self.running:
            return None

        schemes = ['http', 'https']
        for scheme in schemes:
            for path in paths:
                try:
                    url = f"{scheme}://{ip}:{port}{path}"
                    response = get(url, timeout=timeout, verify=False)
                    if response.status_code == 200:
                        return url
                except (exceptions.RequestException, exceptions.Timeout):
                    continue
        return None

    def brute_force_camera(self, ip, port, credentials_list):
        """Пытается подобрать логин и пароль для веб-интерфейса камеры."""
        if not self.running:
            return None

        auth_urls = ['/login.cgi', '/login.html', '/auth', '/api/v1/login']

        for login, password in credentials_list:
            if not self.running:
                break
            for auth_url in auth_urls:
                try:
                    url = f"http://{ip}:{port}{auth_url}"
                    response = get(url, auth=(login, password), timeout=3)
                    if response.status_code == 200:
                        if 'dashboard' in response.text.lower() or 'live' in response.text.lower():
                            return (login, password, url)
                except exceptions.RequestException:
                    continue
        return None

    def scan_camera(self, ip, ports, common_paths, common_creds):
        """Основная функция сканирования одного IP-адреса."""
        if not self.running:
            return None

        open_ports = []
        for port in ports:
            if self.scan_ip(ip, port):
                open_ports.append(port)

        if not open_ports:
            return None

        results = {}
        for port in open_ports:
            if not self.running:
                break
            http_url = self.check_camera_http(str(ip), port, common_paths)
            if http_url:
                results[port] = {'http_url': http_url}
                creds = self.brute_force_camera(str(ip), port, common_creds)
                if creds:
                    results[port]['credentials'] = creds

        return results if results else None


class CameraScannerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.scanner_thread = None
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle("Camera Network Scanner")
        self.setGeometry(100, 100, 1000, 700)

        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        # Main layout
        main_layout = QVBoxLayout(central_widget)

        # Settings group
        settings_group = QGroupBox("Настройки сканирования")
        settings_layout = QFormLayout()

        self.network_input = QLineEdit("192.168.1.0/24")
        self.ports_input = QLineEdit("80,443,554,8080,8888")
        self.timeout_input = QSpinBox()
        self.timeout_input.setRange(1, 10)
        self.timeout_input.setValue(2)
        self.workers_input = QSpinBox()
        self.workers_input.setRange(1, 50)
        self.workers_input.setValue(20)

        settings_layout.addRow("Сеть:", self.network_input)
        settings_layout.addRow("Порты:", self.ports_input)
        settings_layout.addRow("Таймаут (сек):", self.timeout_input)
        settings_layout.addRow("Потоки:", self.workers_input)

        settings_group.setLayout(settings_layout)
        main_layout.addWidget(settings_group)

        # Buttons
        button_layout = QHBoxLayout()
        self.start_btn = QPushButton("Начать сканирование")
        self.stop_btn = QPushButton("Остановить")
        self.stop_btn.setEnabled(False)

        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)

        button_layout.addWidget(self.start_btn)
        button_layout.addWidget(self.stop_btn)
        main_layout.addLayout(button_layout)

        # Progress
        self.progress_bar = QProgressBar()
        self.progress_label = QLabel("Готов к сканированию")
        main_layout.addWidget(self.progress_label)
        main_layout.addWidget(self.progress_bar)

        # Splitter for results and logs
        splitter = QSplitter(Qt.Vertical)

        # Results area
        results_group = QGroupBox("Найденные камеры")
        results_layout = QVBoxLayout()
        self.results_text = QTextEdit()
        self.results_text.setReadOnly(True)
        results_layout.addWidget(self.results_text)
        results_group.setLayout(results_layout)

        # Log area
        log_group = QGroupBox("Лог выполнения")
        log_layout = QVBoxLayout()
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        log_layout.addWidget(self.log_text)
        log_group.setLayout(log_layout)

        splitter.addWidget(results_group)
        splitter.addWidget(log_group)
        splitter.setSizes([400, 200])

        main_layout.addWidget(splitter, 1)

    def start_scan(self):
        try:
            network = self.network_input.text().strip()
            ports = [int(p.strip()) for p in self.ports_input.text().split(',')]

            common_paths = ['/', '/login.html', '/viewer/live.php', '/web/login.html']
            common_credentials = [
                ('admin', 'admin'), ('admin', '12345'), ('admin', 'password'),
                ('admin', ''), ('supervisor', 'supervisor'), ('root', 'root'), ('user', 'user')
            ]

            self.scanner_thread = ScannerThread(network, ports, common_paths, common_credentials)
            self.scanner_thread.progress_signal.connect(self.update_progress)
            self.scanner_thread.result_signal.connect(self.add_result)
            self.scanner_thread.log_signal.connect(self.add_log)
            self.scanner_thread.finished_signal.connect(self.scan_finished)

            self.start_btn.setEnabled(False)
            self.stop_btn.setEnabled(True)
            self.results_text.clear()
            self.add_log(f"[+] Начинаем сканирование сети {network}")
            self.add_log(f"[+] Проверяемые порты: {ports}")

            self.scanner_thread.start()

        except Exception as e:
            self.add_log(f"[-] Ошибка: {e}")

    def stop_scan(self):
        if self.scanner_thread:
            self.scanner_thread.stop()
            self.scanner_thread.wait()
            self.add_log("[!] Сканирование остановлено пользователем")
            self.scan_finished(0)

    def update_progress(self, current, total):
        self.progress_bar.setMaximum(total)
        self.progress_bar.setValue(current)
        self.progress_label.setText(f"Сканирование: {current}/{total} IP-адресов")

    def add_result(self, ip, result):
        text = f"\n[+] Камера найдена: {ip}\n"
        for port, info in result.items():
            text += f"    Порт {port}: {info.get('http_url', 'N/A')}\n"
            if 'credentials' in info:
                login, password, url = info['credentials']
                text += f"    Учетные данные: {login}:{password}\n"
        text += "-" * 50

        self.results_text.moveCursor(QTextCursor.End)
        self.results_text.insertPlainText(text)
        self.results_text.moveCursor(QTextCursor.End)

    def add_log(self, message):
        self.log_text.append(message)
        self.log_text.moveCursor(QTextCursor.End)

    def scan_finished(self, found_count):
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.add_log(f"\n[+] Сканирование завершено. Найдено камер: {found_count}")
        self.progress_label.setText("Сканирование завершено")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = CameraScannerApp()
    window.show()
    sys.exit(app.exec_())