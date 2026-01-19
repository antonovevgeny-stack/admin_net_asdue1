#!/usr/bin/env python3
"""
АСДУЕ - Веб-сканер сети с реальным сканированием
"""

from flask import Flask, render_template, request, jsonify, send_file
import json
import os
import threading
import time
from datetime import datetime
import csv
from docx import Document
import ipaddress

# Импортируем сканер правильно - из модуля scanner.scanner
try:
    from scanner.scanner import NetworkScanner
    scanner = NetworkScanner()
    print("✓ Сканер успешно импортирован")
except ImportError as e:
    print(f"✗ Ошибка импорта сканера: {e}")
    
    class DummyScanner:
        def __init__(self):
            self.is_scanning = False
            self.web_log_callback = None
            
        def set_web_log_callback(self, callback):
            self.web_log_callback = callback
            
        def scan_network(self, network):
            if self.web_log_callback:
                self.web_log_callback(f"Заглушка: сканирование сети {network}", 'info')
            print(f"Заглушка: сканирование сети {network}")
            return []
    
    scanner = DummyScanner()

app = Flask(__name__)

# Создаем директории
for folder in ['uploads', 'results', 'logs', 'static', 'templates']:
    os.makedirs(folder, exist_ok=True)

# Конфигурация
app.config['NETWORKS_FILE'] = 'networks.json'

# Глобальные переменные для статуса сканирования
scan_data = {
    'is_scanning': False,
    'progress': 0,
    'current_network': '',
    'total_networks': 0,
    'scanned_networks': 0,
    'hosts_found': 0,
    'results': [],
    'start_time': None,
    'end_time': None,
    'scan_thread': None,
    'logs': []
}

@app.route('/')
def index():
    """Главная страница АСДУЕ"""
    modules = [
        {'name': '📡 Сканирование сети', 'url': '/scan', 'desc': 'Запуск аудита сети', 'icon': 'radar'},
        {'name': '⚙️ Настройка сетей', 'url': '/networks', 'desc': 'Управление подсетями', 'icon': 'gear'},
        {'name': '📊 Результаты', 'url': '/results', 'desc': 'Просмотр и выгрузка', 'icon': 'table'},
        {'name': '📈 Статистика', 'url': '/stats', 'desc': 'Аналитика сети', 'icon': 'chart'},
    ]
    
    stats = {
        'total_scans': len(scan_data['results']),
        'last_scan': scan_data['end_time'] if scan_data['end_time'] else 'Не выполнялось',
        'networks_count': len(load_networks())
    }
    
    return render_template('index.html', 
                         title="Аудит сети АСДУЕ",
                         modules=modules,
                         stats=stats,
                         is_scanning=scan_data['is_scanning'])

@app.route('/networks', methods=['GET', 'POST'])
def networks():
    """Управление сетями для сканирования"""
    
    if request.method == 'POST':
        action = request.form.get('action', '')
        
        if action == 'add':
            network = request.form.get('network', '').strip()
            if network:
                networks_list = load_networks()
                if network not in networks_list:
                    networks_list.append(network)
                    save_networks(networks_list)
        
        elif action == 'delete':
            network_to_delete = request.form.get('network_to_delete', '')
            if network_to_delete:
                networks_list = load_networks()
                if network_to_delete in networks_list:
                    networks_list.remove(network_to_delete)
                    save_networks(networks_list)
        
        elif action == 'clear':
            save_networks([])
        
        elif 'network_file' in request.files:
            file = request.files['network_file']
            if file.filename:
                content = file.read().decode('utf-8')
                new_networks = [line.strip() for line in content.split('\n') if line.strip()]
                networks_list = load_networks()
                networks_list.extend(new_networks)
                networks_list = list(set(networks_list))
                save_networks(networks_list)
    
    networks_list = load_networks()
    return render_template('networks.html', networks=networks_list)

@app.route('/scan', methods=['GET', 'POST'])
def scan_page():
    """Страница сканирования"""
    
    if request.method == 'POST':
        action = request.form.get('action', '')
        
        if action == 'start' and not scan_data['is_scanning']:
            scan_thread = threading.Thread(target=start_scanning, daemon=True)
            scan_thread.start()
            scan_data['scan_thread'] = scan_thread
            return jsonify({'status': 'started', 'message': 'Сканирование запущено'})
        
        elif action == 'stop' and scan_data['is_scanning']:
            scan_data['is_scanning'] = False
            return jsonify({'status': 'stopping', 'message': 'Остановка сканирования...'})
    
    networks_list = load_networks()
    return render_template('scan.html', 
                         networks=networks_list,
                         is_scanning=scan_data['is_scanning'],
                         scan_data=scan_data)

@app.route('/api/scan/status')
def scan_status():
    """API для получения статуса сканирования"""
    serializable_data = {
        'is_scanning': scan_data['is_scanning'],
        'progress': scan_data['progress'],
        'current_network': scan_data['current_network'],
        'total_networks': scan_data['total_networks'],
        'scanned_networks': scan_data['scanned_networks'],
        'hosts_found': scan_data['hosts_found'],
        'results': scan_data['results'],
        'start_time': scan_data['start_time'],
        'end_time': scan_data['end_time'],
        'logs': scan_data['logs']
    }
    return jsonify(serializable_data)

@app.route('/api/scan/start', methods=['POST'])
def api_start_scan():
    """API для запуска сканирования"""
    if scan_data['is_scanning']:
        return jsonify({'status': 'error', 'message': 'Сканирование уже выполняется'})
    
    networks_list = load_networks()
    if not networks_list:
        return jsonify({'status': 'error', 'message': 'Нет сетей для сканирования'})
    
    scan_thread = threading.Thread(target=start_scanning, daemon=True)
    scan_thread.start()
    scan_data['scan_thread'] = scan_thread
    
    return jsonify({'status': 'success', 'message': 'Сканирование запущено'})

@app.route('/api/scan/stop', methods=['POST'])
def api_stop_scan():
    """API для остановки сканирования"""
    scan_data['is_scanning'] = False
    return jsonify({'status': 'success', 'message': 'Сканирование останавливается'})

@app.route('/api/networks/save', methods=['POST'])
def save_networks_api():
    """API для сохранения списка сетей"""
    try:
        data = request.get_json()
        networks = data.get('networks', [])
        
        valid_networks = []
        invalid_networks = []
        
        for network in networks:
            if validate_network(network):
                valid_networks.append(network)
            else:
                invalid_networks.append(network)
        
        if invalid_networks:
            print(f"Некорректные сети: {invalid_networks}")
        
        save_networks(valid_networks)
        
        return jsonify({
            'status': 'success',
            'message': f'Сохранено {len(valid_networks)} сетей',
            'saved_count': len(valid_networks),
            'invalid_networks': invalid_networks
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400

@app.route('/api/networks/list', methods=['GET'])
def list_networks_api():
    """API для получения списка сетей"""
    networks = load_networks()
    return jsonify({'networks': networks})

@app.route('/api/scan/logs', methods=['GET'])
def get_scan_logs():
    """API для получения логов сканирования"""
    return jsonify({'logs': scan_data.get('logs', [])})

@app.route('/results')
def results():
    """Страница с результатами сканирования"""
    return render_template('results.html', 
                         results=scan_data['results'],
                         hosts_count=len(scan_data['results']),
                         last_scan=scan_data['end_time'])

@app.route('/export/csv')
def export_csv():
    """Экспорт результатов в CSV"""
    if not scan_data['results']:
        return jsonify({'status': 'error', 'message': 'Нет данных для экспорта'}), 400
    
    filename = f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = os.path.join('results', filename)
    
    all_keys = set()
    for host in scan_data['results']:
        all_keys.update(host.keys())
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=sorted(all_keys))
        writer.writeheader()
        writer.writerows(scan_data['results'])
    
    return send_file(filepath, as_attachment=True)

@app.route('/export/docx')
def export_docx():
    """Экспорт результатов в Word"""
    if not scan_data['results']:
        return jsonify({'status': 'error', 'message': 'Нет данных для экспорта'}), 400
    
    filename = f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx"
    filepath = os.path.join('results', filename)
    
    doc = Document()
    
    doc.add_heading('Результаты сканирования сети АСДУЕ', 0)
    doc.add_paragraph(f'Дата сканирования: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    doc.add_paragraph(f'Найдено устройств: {len(scan_data["results"])}')
    doc.add_paragraph(f'Время начала: {scan_data.get("start_time", "N/A")}')
    doc.add_paragraph(f'Время окончания: {scan_data.get("end_time", "N/A")}')
    
    doc.add_page_break()
    doc.add_heading('Обнаруженные устройства', level=1)
    
    table = doc.add_table(rows=1, cols=7)
    table.style = 'Light Grid Accent 1'
    
    headers = table.rows[0].cells
    headers[0].text = 'IP адрес'
    headers[1].text = 'Имя хоста'
    headers[2].text = 'MAC адрес'
    headers[3].text = 'Производитель'
    headers[4].text = 'ОС'
    headers[5].text = 'Статус'
    headers[6].text = 'Время сканирования'
    
    for host in scan_data['results']:
        row_cells = table.add_row().cells
        row_cells[0].text = host.get('ip', '')
        row_cells[1].text = host.get('hostname', '')
        row_cells[2].text = host.get('mac', '')
        row_cells[3].text = host.get('vendor', '')
        row_cells[4].text = host.get('os', '')
        row_cells[5].text = host.get('status', '')
        row_cells[6].text = host.get('scan_time', '')
    
    doc.save(filepath)
    return send_file(filepath, as_attachment=True)

@app.route('/stats')
def stats():
    """Страница статистики"""
    stats_data = {
        'total_hosts': len(scan_data['results']),
        'vendors': {},
        'os_distribution': {},
        'scan_history': []
    }
    
    for host in scan_data['results']:
        vendor = host.get('vendor', 'Unknown')
        stats_data['vendors'][vendor] = stats_data['vendors'].get(vendor, 0) + 1
        
        os_name = host.get('os', 'Unknown')
        stats_data['os_distribution'][os_name] = stats_data['os_distribution'].get(os_name, 0) + 1
    
    return render_template('stats.html', stats=stats_data)

@app.route('/health')
def health():
    """Проверка здоровья сервиса"""
    return jsonify({
        'status': 'healthy',
        'service': 'network-audit-asdue',
        'version': '1.0.0',
        'timestamp': datetime.now().isoformat(),
        'scanning': scan_data['is_scanning'],
        'hosts_in_memory': len(scan_data['results'])
    })

def load_networks():
    """Загрузка списка сетей"""
    networks_file = app.config['NETWORKS_FILE']
    if os.path.exists(networks_file):
        try:
            with open(networks_file, 'r') as f:
                return json.load(f)
        except:
            return []
    return []

def save_networks(networks):
    """Сохранение списка сетей"""
    with open(app.config['NETWORKS_FILE'], 'w') as f:
        json.dump(networks, f, indent=2)

def validate_network(network_str):
    """Проверка корректности формата сети CIDR"""
    try:
        ipaddress.ip_network(network_str, strict=False)
        return True
    except:
        return False

def add_scan_log(message, log_type='info'):
    """Добавление записи в логи сканирования"""
    timestamp = datetime.now().strftime('%H:%M:%S')
    log_entry = {
        'timestamp': timestamp,
        'message': message,
        'type': log_type
    }
    scan_data['logs'].append(log_entry)
    if len(scan_data['logs']) > 1000:
        scan_data['logs'] = scan_data['logs'][-1000:]

def start_scanning():
    """Основная функция сканирования, запускаемая в отдельном потоке"""
    try:
        scan_data['is_scanning'] = True
        scan_data['start_time'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        scan_data['logs'] = []
        scan_data['results'] = []
        scan_data['hosts_found'] = 0
        
        networks_list = load_networks()
        scan_data['total_networks'] = len(networks_list)
        scan_data['scanned_networks'] = 0
        
        add_scan_log(f"Начало сканирования {len(networks_list)} сетей", 'info')
        
        scanner.set_web_log_callback(add_scan_log)
        
        for i, network in enumerate(networks_list):
            if not scan_data['is_scanning']:
                break
                
            scan_data['current_network'] = network
            scan_data['scanned_networks'] = i + 1
            scan_data['progress'] = int(((i + 1) / len(networks_list)) * 100)
            
            add_scan_log(f"Сканирование сети: {network} ({i+1}/{len(networks_list)})", 'info')
            
            hosts = scanner.scan_network(network)
            
            for host in hosts:
                scan_data['results'].append(host)
                scan_data['hosts_found'] += 1
            
            time.sleep(1)
            
        scan_data['is_scanning'] = False
        scan_data['end_time'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        add_scan_log(f"Сканирование завершено. Найдено {scan_data['hosts_found']} устройств", 'success')
        
    except Exception as e:
        scan_data['is_scanning'] = False
        add_scan_log(f"Ошибка при сканировании: {str(e)}", 'error')

if __name__ == '__main__':
    print("Запуск АСДУЕ на http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)
