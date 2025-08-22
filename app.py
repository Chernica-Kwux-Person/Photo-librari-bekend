import os
import datetime
import base64
import hmac
import hashlib
import re
from urllib.parse import parse_qsl
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory, g
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.utils import secure_filename
from pytils import translit as pytils_translit

# --- 1. ИНИЦИАЛИЗАЦИЯ И КОНФИГУРАЦИЯ ---

app = Flask(__name__)

# Получаем секретный ключ из переменных окружения на Render.com
VK_SECRET_KEY = os.environ.get('VK_SECRET_KEY')

# Настройка путей
basedir = os.path.abspath(os.path.dirname(__file__))
instance_path = os.path.join(basedir, 'instance')
UPLOAD_FOLDER = os.path.join(basedir, 'uploads')

# Создание папок, если их нет
if not os.path.exists(instance_path):
    os.makedirs(instance_path)
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# Конфигурация Flask
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(instance_path, 'photos.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# --- 2. НАСТРОЙКА CORS (Cross-Origin Resource Sharing) ---

# Используем регулярное выражение для точного соответствия всем поддоменам vk-apps.com
origins_regex = re.compile(r"https://.*\.vk-apps\.com")

CORS(
    app,
    resources={r"/*": {"origins": origins_regex}},
    supports_credentials=True
)

# --- 3. НАСТРОЙКА БАЗЫ ДАННЫХ ---

db = SQLAlchemy(app)

# Вспомогательная таблица для связи "многие-ко-многим" между фото и тегами
photo_tags = db.Table('photo_tags',
    db.Column('photo_id', db.Integer, db.ForeignKey('photo.id'), primary_key=True),
    db.Column('tag_id', db.Integer, db.ForeignKey('tag.id'), primary_key=True)
)

# Модель для тегов
class Tag(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)

# Модель для фотографий
class Photo(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    filename = db.Column(db.String(100), nullable=False, unique=True)
    vk_user_id = db.Column(db.Integer, nullable=False)
    tags = db.relationship('Tag', secondary=photo_tags, lazy='subquery', backref=db.backref('photos', lazy=True))

    def to_dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'url': f"/uploads/{self.filename}",
            'tags': [tag.name for tag in self.tags]
        }

# Создаем все таблицы в базе данных при первом запуске
with app.app_context():
    db.create_all()

# --- 4. БЕЗОПАСНОСТЬ: ДЕКОРАТОР ПРОВЕРКИ АВТОРИЗАЦИИ VK ---

def check_vk_auth(func):
    @wraps(func)
    def decorated_function(*args, **kwargs):
        # Правильно обрабатываем проверочный CORS-запрос от браузера
        if request.method == 'OPTIONS':
            response = app.make_response()
            response.status_code = 204
            return response

        if not VK_SECRET_KEY:
            app.logger.error('VK_SECRET_KEY is not set!')
            return jsonify({'error': 'Server configuration error'}), 500

        auth_header = request.headers.get('X-VK-Auth')
        if not auth_header:
            return jsonify({'error': 'Unauthorized: Missing X-VK-Auth header'}), 401
        
        try:
            launch_params_str = base64.b64decode(auth_header).decode('utf-8')
            launch_params = dict(parse_qsl(launch_params_str))
        except Exception as e:
            app.logger.error(f'Invalid auth header: {e}')
            return jsonify({'error': 'Unauthorized: Invalid auth header'}), 401

        vk_user_id = launch_params.get('vk_user_id')
        sign = launch_params.get('sign')
        
        if not vk_user_id or not sign:
            return jsonify({'error': 'Unauthorized: vk_user_id or sign is missing'}), 401

        # Формируем строку для проверки подписи из всех vk_ параметров, КРОМЕ 'sign'
        check_params = {k: v for k, v in launch_params.items() if k.startswith('vk_') and k != 'sign'}
        check_str = '&'.join([f"{k}={v}" for k, v in sorted(check_params.items())])
        
        h = hmac.new(VK_SECRET_KEY.encode(), check_str.encode(), hashlib.sha256)
        calculated_sign = h.hexdigest()
        
        if not hmac.compare_digest(calculated_sign, sign):
            return jsonify({'error': 'Unauthorized: Invalid sign'}), 403

        g.vk_user_id = int(vk_user_id)
        return func(*args, **kwargs)
    return decorated_function

# --- 5. API МАРШРУТЫ (ЭНДПОИНТЫ) ---

@app.route('/photos', methods=['GET'])
@check_vk_auth
def get_photos():
    query = Photo.query.filter_by(vk_user_id=g.vk_user_id)
    search_term = request.args.get('search_query', '')
    tag_filter = request.args.get('tag_filter', '')
    if search_term:
        query = query.filter(Photo.title.ilike(f"%{search_term}%"))
    if tag_filter:
        query = query.join(Photo.tags).filter(Tag.name == tag_filter)
    photos = query.order_by(Photo.id.desc()).all()
    return jsonify([photo.to_dict() for photo in photos])

@app.route('/tags', methods=['GET'])
@check_vk_auth
def get_tags():
    user_photos = Photo.query.filter_by(vk_user_id=g.vk_user_id).options(db.joinedload(Photo.tags)).all()
    user_tags = set(tag.name for photo in user_photos for tag in photo.tags)
    return jsonify(sorted(list(user_tags)))

@app.route('/upload', methods=['POST'])
@check_vk_auth
def upload_file():
    if 'file' not in request.files or not request.files['file'].filename:
        return jsonify({'error': 'No file part'}), 400
    file = request.files['file']
    title = request.form.get('title', 'Без названия').strip()
    if not title:
        title = "Без названия"
    tags_string = request.form.get('tags', '')
    original_filename = secure_filename(file.filename)
    name_part, extension = os.path.splitext(original_filename)
    name_part_latin = pytils_translit.slugify(name_part)
    filename_latin = f"{name_part_latin}{extension}" if extension else name_part_latin
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    unique_filename = f"{timestamp}_{g.vk_user_id}_{filename_latin}"
    
    try:
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
        new_photo = Photo(title=title, filename=unique_filename, vk_user_id=g.vk_user_id)
        if tags_string:
            tag_names = [tag.strip().lower() for tag in tags_string.split(',') if tag.strip()]
            for tag_name in tag_names:
                existing_tag = Tag.query.filter_by(name=tag_name).first()
                if not existing_tag:
                    existing_tag = Tag(name=tag_name)
                    db.session.add(existing_tag)
                new_photo.tags.append(existing_tag)
        db.session.add(new_photo)
        db.session.commit()
        return jsonify({'success': True, 'photo': new_photo.to_dict()}), 201
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Database commit failed: {e}")
        return jsonify({'error': 'Database commit failed'}), 500

@app.route('/photo/<int:photo_id>', methods=['DELETE'])
@check_vk_auth
def delete_photo(photo_id):
    photo_to_delete = Photo.query.get(photo_id)
    if not photo_to_delete:
        return jsonify({'error': 'Photo not found'}), 404
    if photo_to_delete.vk_user_id != g.vk_user_id:
        return jsonify({'error': 'Forbidden'}), 403
    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], photo_to_delete.filename)
        db.session.delete(photo_to_delete)
        db.session.commit()
        if os.path.exists(file_path):
            os.remove(file_path)
        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Failed to delete photo: {e}")
        return jsonify({'error': 'Failed to delete photo'}), 500

# Маршрут для отдачи статичных файлов (загруженных картинок)
@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

# Этот блок нужен для локального тестирования. На Render он не будет выполняться.
if __name__ == '__main__':
    app.run(debug=True, port=5000)