from flask import Flask, jsonify, request, render_template, send_from_directory
from firewall_manager import block_ip, unblock_ip, list_rules, backup_rules, restore_rules, block_port
from apscheduler.schedulers.background import BackgroundScheduler
import os

app = Flask(__name__)

# Simple scheduler for demo tasks
scheduler = BackgroundScheduler()
scheduler.start()


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/rules', methods=['GET'])
def api_list_rules():
    return jsonify({'rules': list_rules()})


@app.route('/api/block_ip', methods=['POST'])
def api_block_ip():
    data = request.json or {}
    ip = data.get('ip')
    comment = data.get('comment')
    if not ip:
        return jsonify({'error': 'ip required'}), 400
    ok = block_ip(ip, comment=comment)
    return jsonify({'ok': ok})


@app.route('/api/unblock_ip', methods=['POST'])
def api_unblock_ip():
    data = request.json or {}
    ip = data.get('ip')
    if not ip:
        return jsonify({'error': 'ip req
