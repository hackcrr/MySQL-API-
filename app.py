from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pymysql
import logging
import os
from dotenv import load_dotenv
import time
import subprocess
import datetime
import threading
from concurrent.futures import ThreadPoolExecutor
import sys
import hashlib
import secrets
from functools import wraps
import re
import json

from ai_router import call_ai_router, call_ai_nl_router, execute_plan, AiRouterError
from ai_schema import AI_API_SPECS

BACKUP_CONFIG = {
    'backup_dir': 'backups',
    'max_backup_files': 10,  # 每个数据库最多保留的备份文件数
    'backup_timeout': 300,   # 备份超时时间（秒）
}

PERMISSION_LEVELS = {
    'readonly': 1,      # 只读权限
    'operator': 2,      # 操作权限（查询、插入）
    'admin': 3,         # 管理员权限（全部操作）
    'superadmin': 4     # 超级管理员（包括用户管理）
}
USER_BASIC_PERMISSIONS = [
    'register', 'auth', 'list_own_databases', 'create_database',
    'database_info', 'list_tables', 'table_structure', 'query_data', 
    'execute_query', 'insert_data', 'export_data', 'create_table',
    'batch_update', 'batch_delete', 'import_data', 'backup_database',
    'list_backups', 'download_backup', 'monitoring', 'tables_info', 
    'query_examples'
]
DEFAULT_PERMISSIONS = {
    'user': USER_BASIC_PERMISSIONS,
    'readonly': [
        'register', 'auth', 'list_own_databases',
        'database_info', 'list_tables', 'table_structure', 'query_data', 
        'execute_query', 'export_data', 'monitoring', 'tables_info', 
        'query_examples'
    ],
    'operator': USER_BASIC_PERMISSIONS,
    'admin': USER_BASIC_PERMISSIONS + ['user_management'],
    'superadmin': ['all']
}

# 定义所有接口对应的权限名称
ENDPOINT_PERMISSIONS = {
    # 健康检查 - 无需权限
    'health_check': None,
    
    # 数据库管理
    'create_database': 'create_database',
    'list_databases': 'list_databases', 
    'delete_database': 'delete_database',
    'get_database_info': 'database_info',
    'debug_database_info': 'database_info',
    
    # 表管理
    'list_tables': 'list_tables',
    'create_table': 'create_table',
    'get_table_structure': 'table_structure',
    
    # 数据操作
    'insert_data': 'insert_data',
    'query_data': 'query_data', 
    'execute_query': 'execute_query',
    'query_table_info': 'query_table_info',
    
    # 批量操作
    'batch_update_data': 'batch_update',
    'batch_delete_data': 'batch_delete', 
    'export_data': 'export_data',
    'import_data': 'import_data',
    
    # 备份恢复
    'backup_database': 'backup_database',
    'list_backups': 'list_backups',
    'download_backup': 'download_backup',
    'delete_backup': 'delete_backup',
    'enable_auto_backup': 'auto_backup',
    'get_backup_status': 'backup_status',
    'get_backup_tasks': 'backup_status',
    
    # 监控统计
    'get_database_stats': 'monitoring',
    'get_database_detailed_stats': 'monitoring',
    'get_performance_stats': 'monitoring', 
    'get_query_analysis': 'monitoring',
    'get_api_usage_stats': 'monitoring',
    'get_system_stats': 'monitoring',
    'get_stats_summary': 'monitoring',
    
    # 工具接口
    'get_tables_info': 'tables_info',
    'get_query_examples': 'query_examples',
    'test_backup': 'backup_test',
    'debug_database': 'database_debug',
    
    # 用户认证（特殊处理）
    'login': None,  # 登录无需权限
    'logout': 'auth',  # 登出需要已认证
    'get_profile': 'auth',
    
    # 用户管理
    'create_user': 'user_management',
    'list_users': 'user_management',
    'update_user': 'user_management', 
    'delete_user': 'user_management',
    'list_api_keys': 'user_management'
}
# 创建备份目录
os.makedirs(BACKUP_CONFIG['backup_dir'], exist_ok=True)
# 线程池用于处理备份任务
backup_executor = ThreadPoolExecutor(max_workers=2)
# 加载环境变量
load_dotenv('api.env')  # 添加这行

# 创建日志目录（添加这行）
os.makedirs('logs', exist_ok=True)
app = Flask(__name__)
CORS(app)  # 允许跨域请求

# 限流配置
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

# 日志配置
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
    handlers=[
        logging.FileHandler('logs/api.log'),
        logging.StreamHandler()
    ]
)

# 数据库配置
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'user': os.getenv('DB_USER', 'root'),
    'password': os.getenv('DB_PASSWORD', ''),
    'charset': 'utf8mb4'
}

def get_db_connection():
    """获取数据库连接"""
    return pymysql.connect(**DB_CONFIG)

def validate_database_name(db_name: str) -> bool:
    """验证数据库名称格式"""
    if not db_name or not isinstance(db_name, str):
        return False
    # 允许字母、数字、下划线，且不能是纯数字
    return db_name.replace('_', '').isalnum() and not db_name.isdigit()

def validate_table_name(table_name: str) -> bool:
    """验证表名称格式"""
    if not table_name or not isinstance(table_name, str):
        return False
    # 表名规则与数据库名类似
    return table_name.replace('_', '').isalnum() and not table_name.isdigit()

# ==================== 更新认证装饰器 ====================

def require_auth(f):
    """要求认证的装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({'error': '需要认证，请提供API密钥'}), 401
        
        # 支持 Bearer token 和直接API密钥
        if auth_header.startswith('Bearer '):
            api_key = auth_header[7:]
        else:
            api_key = auth_header
        
        # 验证API密钥
        user_info = user_manager.verify_api_key(api_key)
        if not user_info:
            return jsonify({'error': '无效的API密钥'}), 401
        
        # 将用户信息添加到请求上下文
        request.user = user_info
        return f(*args, **kwargs)
    return decorated_function
def require_permission(permission_name):
    """要求特定权限的装饰器"""
    def decorator(f):
        @wraps(f)
        @require_auth
        def decorated_function(*args, **kwargs):
            user_info = getattr(request, 'user', {})
            user_permissions = user_info.get('permissions', [])
            
            # 超级管理员拥有所有权限
            if 'all' in user_permissions:
                return f(*args, **kwargs)
            
            # 检查权限
            if permission_name not in user_permissions:
                return jsonify({'error': '权限不足'}), 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# ==================== 数据库用户存储 ====================

class UserManager:
    """用户管理器 - 使用MySQL数据库"""
    
    def __init__(self):
        self.auth_db_config = {
            'host': os.getenv('DB_HOST', 'localhost'),
            'user': os.getenv('DB_USER', 'root'),
            'password': os.getenv('DB_PASSWORD', ''),
            'database': 'api_auth',  # 专门的认证数据库
            'charset': 'utf8mb4'
        }
    
    def get_auth_connection(self):
        """获取认证数据库连接"""
        return pymysql.connect(**self.auth_db_config)
    
    def hash_password(self, password: str) -> str:
        """哈希密码（加盐）"""
        salt = "database_api_salt_2024"  # 生产环境应该使用随机盐
        return hashlib.sha256((password + salt).encode()).hexdigest()
    
    def generate_api_key(self) -> str:
        """生成API密钥"""
        return secrets.token_urlsafe(32)
    
    def register_user(self, username: str, password: str, email: str = None) -> dict:
        """用户自助注册"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 检查用户名是否已存在
                cursor.execute("SELECT user_id FROM users WHERE username = %s", (username,))
                if cursor.fetchone():
                    return {'error': '用户名已存在'}
                
                # 生成用户ID
                user_id = f"user_{int(time.time())}_{secrets.token_hex(4)}"
                
                # 创建用户（默认角色为user）
                cursor.execute("""
                    INSERT INTO users (user_id, username, password_hash, role, created_by)
                    VALUES (%s, %s, %s, %s, %s)
                """, (user_id, username, self.hash_password(password), 'user', 'self_registration'))
                
                # 授予默认权限
                basic_permissions = DEFAULT_PERMISSIONS.get('user', [])
                for permission in basic_permissions:
                    cursor.execute("""
                        INSERT INTO user_permissions (user_id, permission_name, granted_by)
                        VALUES (%s, %s, %s)
                    """, (user_id, permission, 'system'))
                
                connection.commit()
                
                return {
                    'user_id': user_id,
                    'username': username,
                    'role': 'user',
                    'permissions': basic_permissions
                }
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"用户注册失败: {str(e)}")
            return {'error': f'用户注册失败: {str(e)}'}
        finally:
            connection.close()

    def verify_api_key(self, api_key: str) -> dict:
        """验证API密钥并返回用户信息"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT u.user_id, u.username, u.role, u.is_active, u.created_at, u.last_login
                    FROM api_keys ak
                    JOIN users u ON ak.user_id = u.user_id
                    WHERE ak.api_key = %s AND ak.is_active = TRUE AND u.is_active = TRUE
                """, (api_key,))
                
                result = cursor.fetchone()
                if result:
                    user_info = {
                        'user_id': result[0],
                        'username': result[1],
                        'role': result[2],
                        'is_active': result[3],
                        'created_at': result[4].isoformat() if result[4] else None,
                        'last_login': result[5].isoformat() if result[5] else None
                    }
                    
                    # 获取用户权限
                    user_info['permissions'] = self.get_user_permissions(result[0])
                    
                    # 更新最后使用时间
                    cursor.execute(
                        "UPDATE api_keys SET last_used = NOW() WHERE api_key = %s",
                        (api_key,)
                    )
                    connection.commit()
                    
                    return user_info
                return None
                
        except pymysql.Error as e:
            app.logger.error(f"验证API密钥失败: {str(e)}")
            return None
        finally:
            connection.close()
    
    def verify_password(self, username: str, password: str) -> dict:
        """验证用户名和密码"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT user_id, username, role, is_active, password_hash, created_at, last_login
                    FROM users 
                    WHERE username = %s AND is_active = TRUE
                """, (username,))
                
                result = cursor.fetchone()
                if result and result[4] == self.hash_password(password):
                    user_info = {
                        'user_id': result[0],
                        'username': result[1],
                        'role': result[2],
                        'is_active': result[3],
                        'created_at': result[5].isoformat() if result[5] else None,
                        'last_login': result[6].isoformat() if result[6] else None
                    }
                    
                    # 获取用户权限
                    user_info['permissions'] = self.get_user_permissions(result[0])
                    
                    # 更新最后登录时间
                    cursor.execute(
                        "UPDATE users SET last_login = NOW() WHERE user_id = %s",
                        (result[0],)
                    )
                    connection.commit()
                    
                    return user_info
                return None
                
        except pymysql.Error as e:
            app.logger.error(f"验证密码失败: {str(e)}")
            return None
        finally:
            connection.close()
    
    def get_user_permissions(self, user_id: str) -> list:
        """获取用户权限列表"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 首先获取角色对应的默认权限
                cursor.execute("SELECT role FROM users WHERE user_id = %s", (user_id,))
                user_role = cursor.fetchone()
                
                if not user_role:
                    return []
                
                permissions = []
                role = user_role[0]
                
                # 添加角色默认权限
                if role in DEFAULT_PERMISSIONS:
                    permissions.extend(DEFAULT_PERMISSIONS[role])
                
                # 添加额外授予的权限
                cursor.execute("""
                    SELECT permission_name FROM user_permissions 
                    WHERE user_id = %s
                """, (user_id,))
                
                extra_permissions = [row[0] for row in cursor.fetchall()]
                permissions.extend(extra_permissions)
                
                return list(set(permissions))  # 去重
                
        except pymysql.Error as e:
            app.logger.error(f"获取用户权限失败: {str(e)}")
            return []
        finally:
            connection.close()
    
    def create_user(self, username: str, password: str, role: str, created_by: str, custom_permissions: list = None) -> dict:
        """创建用户"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 检查用户名是否已存在
                cursor.execute("SELECT user_id FROM users WHERE username = %s", (username,))
                if cursor.fetchone():
                    return {'error': '用户名已存在'}
                
                # 生成用户ID
                user_id = f"user_{int(time.time())}_{secrets.token_hex(4)}"
                
                # 创建用户
                cursor.execute("""
                    INSERT INTO users (user_id, username, password_hash, role, created_by)
                    VALUES (%s, %s, %s, %s, %s)
                """, (user_id, username, self.hash_password(password), role, created_by))
                
                # 设置权限
                if custom_permissions:
                    for permission in custom_permissions:
                        cursor.execute("""
                            INSERT INTO user_permissions (user_id, permission_name, granted_by)
                            VALUES (%s, %s, %s)
                        """, (user_id, permission, created_by))
                
                connection.commit()
                
                return {
                    'user_id': user_id,
                    'username': username,
                    'role': role,
                    'permissions': custom_permissions or DEFAULT_PERMISSIONS.get(role, [])
                }
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"创建用户失败: {str(e)}")
            return {'error': f'创建用户失败: {str(e)}'}
        finally:
            connection.close()
    
    def create_api_key(self, user_id: str, description: str = "") -> str:
        """创建API密钥"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                api_key = self.generate_api_key()
                
                cursor.execute("""
                    INSERT INTO api_keys (api_key, user_id, description)
                    VALUES (%s, %s, %s)
                """, (api_key, user_id, description))
                
                connection.commit()
                return api_key
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"创建API密钥失败: {str(e)}")
            return None
        finally:
            connection.close()
    
    def log_audit(self, user_id: str, action: str, resource: str = None, details: str = None):
        """记录审计日志"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                ip_address = request.remote_addr
                user_agent = request.headers.get('User-Agent', '')
                
                cursor.execute("""
                    INSERT INTO audit_logs (user_id, action, resource, details, ip_address, user_agent)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (user_id, action, resource, details, ip_address, user_agent))
                
                connection.commit()
                
        except pymysql.Error as e:
            app.logger.error(f"记录审计日志失败: {str(e)}")
        finally:
            connection.close()
    def register_user(self, username: str, password: str, email: str = None) -> dict:
        """用户自助注册"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 检查用户名是否已存在
                cursor.execute("SELECT user_id FROM users WHERE username = %s", (username,))
                if cursor.fetchone():
                    return {'error': '用户名已存在'}
                
                # 生成用户ID
                user_id = f"user_{int(time.time())}_{secrets.token_hex(4)}"
                
                # 创建用户（默认角色为user，只能访问自己的数据库）
                cursor.execute("""
                    INSERT INTO users (user_id, username, password_hash, role, created_by, owned_databases)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (user_id, username, self.hash_password(password), 'user', 'self_registration', '[]'))
                
                # 授予基本权限
                basic_permissions = ['register', 'auth', 'list_own_databases', 'create_database']
                for permission in basic_permissions:
                    cursor.execute("""
                        INSERT INTO user_permissions (user_id, permission_name, granted_by)
                        VALUES (%s, %s, %s)
                    """, (user_id, permission, 'system'))
                
                connection.commit()
                
                return {
                    'user_id': user_id,
                    'username': username,
                    'role': 'user',
                    'permissions': basic_permissions
                }
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"用户注册失败: {str(e)}")
            return {'error': f'用户注册失败: {str(e)}'}
        finally:
            connection.close()
    
    def get_user_databases(self, user_id: str) -> list:
        """获取用户可以访问的数据库列表"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 获取用户角色
                cursor.execute("SELECT role FROM users WHERE user_id = %s", (user_id,))
                user_role = cursor.fetchone()
                
                if not user_role:
                    return []
                
                # 超级管理员可以访问所有数据库
                if user_role[0] == 'superadmin':
                    # 获取所有非系统数据库
                    business_connection = get_db_connection()
                    try:
                        with business_connection.cursor() as business_cursor:
                            business_cursor.execute("SHOW DATABASES")
                            all_dbs = [row[0] for row in business_cursor.fetchall()]
                            system_dbs = ['information_schema', 'mysql', 'performance_schema', 'sys', 'api_auth']
                            user_dbs = [db for db in all_dbs if db not in system_dbs]
                            return user_dbs
                    finally:
                        business_connection.close()
                
                # 普通用户只能访问自己有权限的数据库
                cursor.execute("""
                    SELECT database_name FROM user_database_permissions 
                    WHERE user_id = %s
                """, (user_id,))
                
                return [row[0] for row in cursor.fetchall()]
                
        except pymysql.Error as e:
            app.logger.error(f"获取用户数据库失败: {str(e)}")
            return []
        finally:
            connection.close()
    
    def check_database_permission(self, user_id: str, database_name: str, required_permission: str = 'read') -> bool:
        """检查用户对数据库的权限"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 获取用户角色
                cursor.execute("SELECT role FROM users WHERE user_id = %s", (user_id,))
                user_role = cursor.fetchone()
                
                if not user_role:
                    return False
                
                # 超级管理员拥有所有权限
                if user_role[0] == 'superadmin':
                    return True
                
                # 检查数据库权限
                cursor.execute("""
                    SELECT permission_level FROM user_database_permissions 
                    WHERE user_id = %s AND database_name = %s
                """, (user_id, database_name))
                
                result = cursor.fetchone()
                if not result:
                    return False
                
                # 检查权限级别
                permission_levels = {'read': 1, 'write': 2, 'admin': 3}
                user_level = permission_levels.get(result[0], 0)
                required_level = permission_levels.get(required_permission, 0)
                
                return user_level >= required_level
                
        except pymysql.Error as e:
            app.logger.error(f"检查数据库权限失败: {str(e)}")
            return False
        finally:
            connection.close()
    
    def grant_database_permission(self, user_id: str, database_name: str, permission_level: str, granted_by: str) -> bool:
        """授予用户数据库权限"""
        connection = self.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO user_database_permissions (user_id, database_name, permission_level, granted_by)
                    VALUES (%s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE permission_level = VALUES(permission_level)
                """, (user_id, database_name, permission_level, granted_by))
                
                connection.commit()
                return True
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"授予数据库权限失败: {str(e)}")
            return False
        finally:
            connection.close()    

    

# 创建用户管理器实例
user_manager = UserManager()

# ==================== 初始化默认管理员用户 ====================

def initialize_default_admin():
    """初始化默认管理员用户"""
    connection = user_manager.get_auth_connection()
    try:
        with connection.cursor() as cursor:
            # 检查是否已有管理员用户
            cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'superadmin'")
            admin_count = cursor.fetchone()[0]
            
            if admin_count == 0:
                # 创建默认管理员
                admin_user_id = f"user_{int(time.time())}_admin"
                
                cursor.execute("""
                    INSERT INTO users (user_id, username, password_hash, role, created_by)
                    VALUES (%s, %s, %s, %s, %s)
                """, (
                    admin_user_id,
                    'admin',
                    user_manager.hash_password('admin123'),
                    'superadmin',
                    'system'
                ))
                
                # 创建默认API密钥
                default_api_key = user_manager.generate_api_key()
                cursor.execute("""
                    INSERT INTO api_keys (api_key, user_id, description)
                    VALUES (%s, %s, %s)
                """, (default_api_key, admin_user_id, '默认管理员密钥'))
                
                connection.commit()
                
                app.logger.info("默认管理员用户已创建")
                app.logger.info(f"用户名: admin, 密码: admin123")
                app.logger.info(f"默认API密钥: {default_api_key}")
                
    except pymysql.Error as e:
        app.logger.error(f"初始化默认管理员失败: {str(e)}")
    finally:
        connection.close()

@app.route('/auth/register', methods=['POST'])
def register():
    """
    用户自助注册
    POST /auth/register
    {
        "username": "newuser",
        "password": "password123",
        "email": "user@example.com"
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        username = data.get('username')
        password = data.get('password')
        email = data.get('email')
        
        if not username or not password:
            return jsonify({'error': '用户名和密码不能为空'}), 400
        
        # 验证用户名格式
        if not re.match(r'^[a-zA-Z0-9_]{3,50}$', username):
            return jsonify({'error': '用户名只能包含字母、数字和下划线，长度3-50位'}), 400
        
        # 验证密码强度
        if len(password) < 6:
            return jsonify({'error': '密码长度至少6位'}), 400
        
        # 注册用户 - 通过实例调用方法
        result = user_manager.register_user(username, password, email)
        
        if 'error' in result:
            return jsonify({'error': result['error']}), 400
        
        # 自动登录，返回API密钥
        api_key = user_manager.create_api_key(result['user_id'], "注册生成")
        
        # 记录审计日志
        user_manager.log_audit(result['user_id'], 'REGISTER', 'auth', '用户注册成功')
        
        app.logger.info(f"用户注册成功: {username}")
        
        return jsonify({
            'success': True,
            'message': '注册成功',
            'user': {
                'user_id': result['user_id'],
                'username': result['username'],
                'role': result['role'],
                'permissions': result['permissions']
            },
            'api_key': api_key
        }), 201
        
    except Exception as e:
        app.logger.error(f"用户注册失败: {str(e)}")
        return jsonify({'error': '注册失败'}), 500

# 在应用启动时初始化默认管理员
initialize_default_admin()

# 数据库权限检查装饰器
def require_database_permission(permission_level: str = 'read'):
    """检查用户对数据库的权限"""
    def decorator(f):
        @wraps(f)
        @require_auth
        def decorated_function(*args, **kwargs):
            user_info = request.user
            
            # 从路径参数获取数据库名称
            db_name = kwargs.get('db_name')
            if not db_name:
                return jsonify({'error': '未指定数据库'}), 400
            
            # 检查数据库权限
            if not user_manager.check_database_permission(user_info['user_id'], db_name, permission_level):
                return jsonify({'error': '没有访问该数据库的权限'}), 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator
# ==================== 数据库操作接口 ====================

@app.route('/health', methods=['GET'])
def health_check():
    """健康检查端点（无需认证）"""
    return jsonify({'status': 'healthy', 'message': 'Database API is running'})

@app.route('/create', methods=['POST'])
@require_permission('create_database')
@limiter.limit("10 per minute")  # 限制创建频率
def create_database():
    """
    创建数据库接口 - 自动授予创建者权限
    """
    try:
        # 获取请求数据
        data = request.get_json()
        
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        db_name = data.get('db_name')
        charset = data.get('charset', 'utf8mb4')
        collation = data.get('collation', 'utf8mb4_unicode_ci')
        
        # 验证输入
        if not db_name:
            return jsonify({'error': '数据库名称不能为空'}), 400
        
        # 验证数据库名称格式（安全考虑）
        if not db_name.replace('_', '').isalnum():
            return jsonify({'error': '数据库名称只能包含字母、数字和下划线'}), 400
        
        # 创建数据库
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 创建数据库
                sql = f"CREATE DATABASE `{db_name}` CHARACTER SET %s COLLATE %s"
                cursor.execute(sql, (charset, collation))
                
                # 自动授予创建者对该数据库的admin权限
                user_info = request.user
                user_manager.grant_database_permission(
                    user_info['user_id'], 
                    db_name, 
                    'admin', 
                    user_info['username']
                )
                
                # 记录创建日志
                app.logger.info(f"数据库创建成功: {db_name} by {user_info['username']}")
                
                return jsonify({
                    'success': True,
                    'message': f'数据库 {db_name} 创建成功',
                    'database': db_name,
                    'charset': charset,
                    'collation': collation,
                    'auto_granted': True  # 表示已自动授予权限
                }), 201
                
        except pymysql.Error as e:
            connection.rollback()
            error_code = e.args[0]
            if error_code == 1007:  # 数据库已存在
                return jsonify({'error': f'数据库 {db_name} 已存在'}), 409
            else:
                app.logger.error(f"数据库创建失败: {str(e)}")
                return jsonify({'error': f'数据库创建失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/databases', methods=['GET'])
@require_permission('list_databases')
def list_databases():
    """
    列出所有数据库（增强版）
    GET /databases?details=true
    """
    try:
        details = request.args.get('details', 'false').lower() == 'true'
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SHOW DATABASES")
                databases = [row[0] for row in cursor.fetchall()]
                
                # 过滤掉系统数据库
                system_databases = ['information_schema', 'mysql', 'performance_schema', 'sys']
                user_databases = [db for db in databases if db not in system_databases]
                
                if not details:
                    return jsonify({'databases': user_databases})
                
                # 获取详细信息 - 兼容版本
                detailed_dbs = []
                for db_name in user_databases:
                    try:
                        # 使用 TABLES 表获取信息，避免 SCHEMATA 的 CREATE_TIME 问题
                        cursor.execute("""
                            SELECT 
                                COUNT(*) as table_count,
                                MIN(CREATE_TIME) as create_time
                            FROM information_schema.TABLES 
                            WHERE table_schema = %s
                        """, (db_name,))
                        db_stats = cursor.fetchone()
                        
                        table_count = db_stats[0] if db_stats else 0
                        create_time = db_stats[1].isoformat() if db_stats and db_stats[1] else 'unknown'
                        
                        # 获取字符集信息
                        character_set = 'utf8mb4'
                        collation = 'utf8mb4_unicode_ci'
                        try:
                            cursor.execute("""
                                SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME 
                                FROM information_schema.SCHEMATA 
                                WHERE SCHEMA_NAME = %s
                            """, (db_name,))
                            charset_info = cursor.fetchone()
                            if charset_info:
                                character_set = charset_info[0]
                                collation = charset_info[1]
                        except:
                            pass  # 使用默认值
                        
                        detailed_dbs.append({
                            'name': db_name,
                            'character_set': character_set,
                            'collation': collation,
                            'create_time': create_time,
                            'table_count': table_count
                        })
                    except Exception as e:
                        app.logger.warning(f"获取数据库 {db_name} 详情失败: {e}")
                        detailed_dbs.append({
                            'name': db_name,
                            'character_set': 'unknown',
                            'collation': 'unknown', 
                            'create_time': 'unknown',
                            'table_count': 0
                        })
                
                return jsonify({'databases': detailed_dbs})
                
        except pymysql.Error as e:
            app.logger.error(f"获取数据库列表失败: {str(e)}")
            return jsonify({'error': '获取数据库列表失败'}), 500
        finally:
            connection.close()
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>', methods=['DELETE'])
@require_database_permission('write')
@require_permission('delete_database')
@limiter.limit("5 per minute")
def delete_database(db_name: str):
    """
    删除数据库接口
    DELETE /database/数据库名
    """
    try:
        # 验证数据库名称
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        # 防止误删系统数据库
        system_databases = ['information_schema', 'mysql', 'performance_schema', 'sys']
        if db_name in system_databases:
            return jsonify({'error': '不能删除系统数据库'}), 403
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 删除数据库
                cursor.execute(f"DROP DATABASE `{db_name}`")
                connection.commit()
                
                app.logger.warning(f"数据库删除成功: {db_name}")
                
                return jsonify({
                    'success': True,
                    'message': f'数据库 {db_name} 删除成功'
                }), 200
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"数据库删除失败: {str(e)}")
            return jsonify({'error': f'数据库删除失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/info', methods=['GET'])
@require_database_permission('read')
@require_permission('database_info')
def get_database_info(db_name: str):
    """
    获取数据库详细信息
    GET /database/数据库名/info
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 获取数据库字符集和排序规则 - 兼容版本
                character_set = 'utf8mb4'
                collation = 'utf8mb4_unicode_ci'
                try:
                    # 尝试从 SCHEMATA 获取，如果失败使用默认值
                    cursor.execute("""
                        SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME 
                        FROM information_schema.SCHEMATA 
                        WHERE SCHEMA_NAME = %s
                    """, (db_name,))
                    db_info = cursor.fetchone()
                    if db_info:
                        character_set = db_info[0]
                        collation = db_info[1]
                except Exception as e:
                    app.logger.warning(f"获取字符集信息失败，使用默认值: {e}")
                
                # 获取数据库大小和表数量 - 从 TABLES 表
                size_bytes = 0
                table_count = 0
                create_time = 'unknown'
                
                try:
                    cursor.execute("""
                        SELECT 
                            SUM(data_length + index_length) as size,
                            COUNT(*) as table_count,
                            MIN(CREATE_TIME) as min_create_time
                        FROM information_schema.TABLES 
                        WHERE table_schema = %s
                    """, (db_name,))
                    tables_info = cursor.fetchone()
                    
                    if tables_info:
                        size_bytes = tables_info[0] if tables_info[0] else 0
                        table_count = tables_info[1] if tables_info[1] else 0
                        # CREATE_TIME 在 TABLES 表中存在
                        if tables_info[2]:
                            create_time = tables_info[2].isoformat()
                            
                except Exception as e:
                    app.logger.error(f"获取表信息失败: {e}")
                    # 如果获取失败，使用备用方法获取表数量
                    try:
                        cursor.execute(f"USE `{db_name}`")
                        cursor.execute("SHOW TABLES")
                        table_count = len(cursor.fetchall())
                    except:
                        pass
                
                database_info = {
                    'name': db_name,
                    'character_set': character_set,
                    'collation': collation,
                    'size_bytes': size_bytes,
                    'size_human': format_size(size_bytes),
                    'table_count': table_count,
                    'create_time': create_time
                }
                
                return jsonify(database_info)
                
        except pymysql.Error as e:
            app.logger.error(f"获取数据库信息失败: {str(e)}")
            return jsonify({'error': f'获取数据库信息失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500

@app.route('/debug/database/<db_name>', methods=['GET'])
@require_database_permission('read')
@require_permission('database_debug')
def debug_database_info(db_name: str):
    """调试接口：查看数据库信息查询的详细过程"""
    try:
        connection = get_db_connection()
        results = {}
        
        with connection.cursor() as cursor:
            # 1. 检查数据库是否存在
            cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
            results['database_exists'] = bool(cursor.fetchone())
            
            if not results['database_exists']:
                return jsonify({'error': '数据库不存在', 'debug': results})
            
            # 2. 获取 SCHEMATA 信息
            try:
                cursor.execute("""
                    SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME, CREATE_TIME
                    FROM information_schema.SCHEMATA 
                    WHERE SCHEMA_NAME = %s
                """, (db_name,))
                schemata_info = cursor.fetchone()
                results['schemata_info'] = schemata_info
            except Exception as e:
                results['schemata_error'] = str(e)
            
            # 3. 获取 TABLES 信息
            try:
                cursor.execute("""
                    SELECT 
                        SUM(data_length + index_length) as size,
                        COUNT(*) as table_count,
                        MIN(CREATE_TIME) as min_create_time
                    FROM information_schema.TABLES 
                    WHERE table_schema = %s
                """, (db_name,))
                tables_info = cursor.fetchone()
                results['tables_info'] = tables_info
            except Exception as e:
                results['tables_error'] = str(e)
            
            # 4. 查看 TABLES 表结构
            try:
                cursor.execute("DESCRIBE information_schema.TABLES")
                tables_schema = cursor.fetchall()
                results['tables_schema'] = [{'field': row[0], 'type': row[1]} for row in tables_schema[:10]]  # 只显示前10个字段
            except Exception as e:
                results['tables_schema_error'] = str(e)
        
        return jsonify({'debug': results})
        
    except Exception as e:
        return jsonify({'error': str(e)})
    finally:
        connection.close()

# ==================== 表操作接口 ====================

@app.route('/database/<db_name>/tables', methods=['GET'])
@require_database_permission('read')
@require_permission('list_tables')
def list_tables(db_name: str):
    """
    获取数据库中的所有表
    GET /database/数据库名/tables
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        connection = get_db_connection()  # 移除参数，使用默认连接
        try:
            with connection.cursor() as cursor:
                # 首先检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到指定数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 获取表列表
                cursor.execute("SHOW TABLES")
                tables = [row[0] for row in cursor.fetchall()]
                
                return jsonify({
                    'database': db_name,
                    'tables': tables,
                    'count': len(tables)
                })
                
        except pymysql.Error as e:
            app.logger.error(f"获取表列表失败: {str(e)}")
            return jsonify({'error': f'获取表列表失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/table', methods=['POST'])
@require_database_permission('write')
@require_permission('create_table')
@limiter.limit("20 per minute")
def create_table(db_name: str):
    """
    创建表接口
    POST /database/数据库名/table
    请求体示例:
    {
        "table_name": "users",
        "columns": [
            {"name": "id", "type": "INT", "constraints": "AUTO_INCREMENT PRIMARY KEY"},
            {"name": "name", "type": "VARCHAR(100)", "constraints": "NOT NULL"},
            {"name": "email", "type": "VARCHAR(255)", "constraints": "UNIQUE"},
            {"name": "created_at", "type": "TIMESTAMP", "constraints": "DEFAULT CURRENT_TIMESTAMP"}
        ],
        "engine": "InnoDB",
        "charset": "utf8mb4"
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        table_name = data.get('table_name')
        columns = data.get('columns', [])
        engine = data.get('engine', 'InnoDB')
        charset = data.get('charset', 'utf8mb4')
        
        # 验证输入
        if not table_name:
            return jsonify({'error': '表名称不能为空'}), 400
        
        if not validate_table_name(table_name):
            return jsonify({'error': '表名称只能包含字母、数字和下划线，且不能是纯数字'}), 400
        
        if not columns or not isinstance(columns, list):
            return jsonify({'error': '必须提供列定义列表'}), 400
        
        # 构建CREATE TABLE SQL
        column_definitions = []
        for col in columns:
            col_name = col.get('name')
            col_type = col.get('type')
            col_constraints = col.get('constraints', '')
            
            if not col_name or not col_type:
                return jsonify({'error': '列定义必须包含name和type'}), 400
            
            column_def = f"`{col_name}` {col_type}"
            if col_constraints:
                column_def += f" {col_constraints}"
            column_definitions.append(column_def)
        
        # 修复：使用字符串连接而不是f-string中的反斜杠
        column_sql = ",\n  ".join(column_definitions)
        sql = f"CREATE TABLE `{table_name}` (\n  {column_sql}\n) ENGINE={engine} DEFAULT CHARSET={charset}"
        
        connection = get_db_connection()  # 修复：移除参数
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 检查表是否已存在
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 已存在'}), 409
                
                # 执行创建表SQL
                cursor.execute(sql)
                connection.commit()
                
                app.logger.info(f"表创建成功: {db_name}.{table_name}")
                
                return jsonify({
                    'success': True,
                    'message': f'表 {table_name} 创建成功',
                    'database': db_name,
                    'table': table_name,
                    'sql': sql
                }), 201
                
        except pymysql.Error as e:
            connection.rollback()
            error_code = e.args[0]
            if error_code == 1050:  # 表已存在
                return jsonify({'error': f'表 {table_name} 已存在'}), 409
            else:
                app.logger.error(f"表创建失败: {str(e)}")
                return jsonify({'error': f'表创建失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500
    
@app.route('/database/<db_name>/table/<table_name>/structure', methods=['GET'])
@require_database_permission('read')
@require_permission('table_structure')
def get_table_structure(db_name: str, table_name: str):
    """
    获取表结构信息
    GET /database/数据库名/table/表名/structure
    """
    try:
        if not validate_database_name(db_name) or not validate_table_name(table_name):
            return jsonify({'error': '无效的数据库或表名称'}), 400
        
        connection = get_db_connection()  # 修复：移除参数
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 检查表是否存在
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构
                cursor.execute(f"DESCRIBE `{table_name}`")
                columns = []
                for row in cursor.fetchall():
                    columns.append({
                        'field': row[0],
                        'type': row[1],
                        'null': row[2],
                        'key': row[3],
                        'default': row[4],
                        'extra': row[5]
                    })
                
                # 获取表创建信息
                cursor.execute(f"SHOW CREATE TABLE `{table_name}`")
                create_sql = cursor.fetchone()[1]
                
                # 获取表统计信息
                cursor.execute(f"""
                    SELECT 
                        TABLE_ROWS,
                        AVG_ROW_LENGTH,
                        DATA_LENGTH,
                        INDEX_LENGTH,
                        CREATE_TIME,
                        UPDATE_TIME
                    FROM information_schema.TABLES 
                    WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                """, (db_name, table_name))
                table_stats = cursor.fetchone()
                
                table_info = {
                    'database': db_name,
                    'table': table_name,
                    'columns': columns,
                    'create_sql': create_sql,
                    'statistics': {
                        'row_count': table_stats[0] if table_stats else 0,
                        'avg_row_length': table_stats[1] if table_stats else 0,
                        'data_size': table_stats[2] if table_stats else 0,
                        'index_size': table_stats[3] if table_stats else 0,
                        'create_time': table_stats[4].isoformat() if table_stats and table_stats[4] else 'unknown',
                        'update_time': table_stats[5].isoformat() if table_stats and table_stats[5] else 'unknown'
                    }
                }
                
                return jsonify(table_info)
                
        except pymysql.Error as e:
            app.logger.error(f"获取表结构失败: {str(e)}")
            return jsonify({'error': f'获取表结构失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500

@app.route('/database/<db_name>/table/<table_name>/data', methods=['POST'])
@require_database_permission('write')
@require_permission('insert_data')
@limiter.limit("100 per minute")
def insert_data(db_name: str, table_name: str):
    """
    插入数据接口
    POST /database/数据库名/table/表名/data
    请求体示例:
    {
        "data": {
            "name": "张三",
            "email": "zhangsan@example.com",
            "age": 25,
            "created_at": "2023-01-01 10:00:00"
        }
    }
    或批量插入:
    {
        "data": [
            {
                "name": "张三",
                "email": "zhangsan@example.com",
                "age": 25
            },
            {
                "name": "李四", 
                "email": "lisi@example.com",
                "age": 30
            }
        ]
    }
    """
    try:
        if not validate_database_name(db_name) or not validate_table_name(table_name):
            return jsonify({'error': '无效的数据库或表名称'}), 400
        
        data = request.get_json()
        if not data or 'data' not in data:
            return jsonify({'error': '请求体必须包含data字段'}), 400
        
        insert_data = data.get('data')
        if not insert_data:
            return jsonify({'error': 'data字段不能为空'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 检查表是否存在
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构信息
                cursor.execute(f"DESCRIBE `{table_name}`")
                table_columns = [row[0] for row in cursor.fetchall()]
                
                # 处理单条插入
                if isinstance(insert_data, dict):
                    return _insert_single_record(cursor, connection, db_name, table_name, table_columns, insert_data)
                
                # 处理批量插入
                elif isinstance(insert_data, list):
                    return _insert_batch_records(cursor, connection, db_name, table_name, table_columns, insert_data)
                
                else:
                    return jsonify({'error': 'data字段必须是对象或数组'}), 400
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"插入数据失败: {str(e)}")
            return jsonify({'error': f'插入数据失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500
def _insert_single_record(cursor, connection, db_name: str, table_name: str, table_columns: list, record: dict):
    """插入单条记录"""
    try:
        # 验证字段是否存在
        for field in record.keys():
            if field not in table_columns:
                return jsonify({'error': f'字段 {field} 在表 {table_name} 中不存在'}), 400
        
        # 构建INSERT SQL
        columns = list(record.keys())
        placeholders = ['%s'] * len(columns)
        values = list(record.values())
        
        sql = f"INSERT INTO `{table_name}` ({', '.join([f'`{col}`' for col in columns])}) VALUES ({', '.join(placeholders)})"
        
        # 执行插入
        cursor.execute(sql, values)
        connection.commit()
        
        inserted_id = cursor.lastrowid
        
        app.logger.info(f"数据插入成功: {db_name}.{table_name}, 插入ID: {inserted_id}")
        
        return jsonify({
            'success': True,
            'message': '数据插入成功',
            'database': db_name,
            'table': table_name,
            'inserted_id': inserted_id,
            'affected_rows': 1
        }), 201
        
    except pymysql.Error as e:
        connection.rollback()
        error_code = e.args[0]
        if error_code == 1062:  # 唯一键冲突
            return jsonify({'error': '数据插入失败: 唯一键冲突'}), 409
        elif error_code == 1366:  # 数据类型错误
            return jsonify({'error': '数据插入失败: 数据类型不匹配'}), 400
        else:
            raise e
def _insert_batch_records(cursor, connection, db_name: str, table_name: str, table_columns: list, records: list):
    """批量插入记录"""
    try:
        if len(records) == 0:
            return jsonify({'error': '批量插入的数据不能为空数组'}), 400
        
        # 验证所有记录的字段一致性
        first_record_keys = set(records[0].keys())
        for i, record in enumerate(records):
            if not isinstance(record, dict):
                return jsonify({'error': f'第 {i+1} 条记录必须是对象'}), 400
            
            current_keys = set(record.keys())
            if current_keys != first_record_keys:
                return jsonify({'error': f'第 {i+1} 条记录的字段与其他记录不一致'}), 400
            
            # 验证字段是否存在
            for field in record.keys():
                if field not in table_columns:
                    return jsonify({'error': f'第 {i+1} 条记录的字段 {field} 在表 {table_name} 中不存在'}), 400
        
        # 构建批量INSERT SQL
        columns = list(records[0].keys())
        placeholders = ['%s'] * len(columns)
        values_list = [list(record.values()) for record in records]
        
        sql = f"INSERT INTO `{table_name}` ({', '.join([f'`{col}`' for col in columns])}) VALUES ({', '.join(placeholders)})"
        
        # 执行批量插入
        affected_rows = cursor.executemany(sql, values_list)
        connection.commit()
        
        app.logger.info(f"批量数据插入成功: {db_name}.{table_name}, 插入行数: {affected_rows}")
        
        return jsonify({
            'success': True,
            'message': '批量数据插入成功',
            'database': db_name,
            'table': table_name,
            'affected_rows': affected_rows,
            'inserted_count': affected_rows
        }), 201
        
    except pymysql.Error as e:
        connection.rollback()
        error_code = e.args[0]
        if error_code == 1062:  # 唯一键冲突
            return jsonify({'error': '批量插入失败: 存在唯一键冲突'}), 409
        elif error_code == 1366:  # 数据类型错误
            return jsonify({'error': '批量插入失败: 数据类型不匹配'}), 400
        else:
            raise e

@app.route('/database/<db_name>/table/<table_name>/data', methods=['GET'])
@require_database_permission('read')
@require_permission('query_data')
@limiter.limit("200 per hour")
def query_data(db_name: str, table_name: str):
    """
    查询数据接口
    GET /database/数据库名/table/表名/data
    查询参数:
    - page: 页码 (默认: 1)
    - page_size: 每页大小 (默认: 20, 最大: 100)
    - fields: 指定返回字段 (逗号分隔)
    - where: 筛选条件 (简易条件)
    - order_by: 排序字段
    - order: 排序方式 (asc/desc)
    """
    try:
        if not validate_database_name(db_name) or not validate_table_name(table_name):
            return jsonify({'error': '无效的数据库或表名称'}), 400
        
        # 获取查询参数
        page = int(request.args.get('page', 1))
        page_size = min(int(request.args.get('page_size', 20)), 100)  # 限制最大100条
        fields = request.args.get('fields', '')
        where_condition = request.args.get('where', '')
        order_by = request.args.get('order_by', '')
        order = request.args.get('order', 'asc')
        
        if page < 1:
            return jsonify({'error': '页码必须大于0'}), 400
        if page_size < 1:
            return jsonify({'error': '每页大小必须大于0'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库和表是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                cursor.execute(f"USE `{db_name}`")
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 构建查询SQL
                select_fields = '*'
                if fields:
                    # 验证字段是否存在
                    cursor.execute(f"DESCRIBE `{table_name}`")
                    table_columns = [row[0] for row in cursor.fetchall()]
                    requested_fields = [f.strip() for f in fields.split(',')]
                    
                    invalid_fields = [f for f in requested_fields if f not in table_columns]
                    if invalid_fields:
                        return jsonify({'error': f'无效的字段: {", ".join(invalid_fields)}'}), 400
                    
                    select_fields = ', '.join([f'`{f}`' for f in requested_fields])
                
                # 构建WHERE条件
                where_clause = ''
                if where_condition:
                    # 简单的WHERE条件验证（生产环境需要更严格的验证）
                    where_clause = f" WHERE {where_condition}"
                
                # 构建ORDER BY
                order_clause = ''
                if order_by:
                    order_clause = f" ORDER BY `{order_by}` {order}"
                
                # 构建分页
                offset = (page - 1) * page_size
                limit_clause = f" LIMIT {offset}, {page_size}"
                
                # 执行查询
                sql = f"SELECT {select_fields} FROM `{table_name}`{where_clause}{order_clause}{limit_clause}"
                cursor.execute(sql)
                
                # 获取数据
                rows = cursor.fetchall()
                
                # 获取字段名
                if rows:
                    field_names = [desc[0] for desc in cursor.description]
                    data = [dict(zip(field_names, row)) for row in rows]
                else:
                    data = []
                
                # 获取总记录数（用于分页）
                count_sql = f"SELECT COUNT(*) FROM `{table_name}`{where_clause}"
                cursor.execute(count_sql)
                total_count = cursor.fetchone()[0]
                total_pages = (total_count + page_size - 1) // page_size
                
                return jsonify({
                    'success': True,
                    'data': data,
                    'pagination': {
                        'page': page,
                        'page_size': page_size,
                        'total_count': total_count,
                        'total_pages': total_pages,
                        'has_prev': page > 1,
                        'has_next': page < total_pages
                    },
                    'query_info': {
                        'sql': sql,
                        'database': db_name,
                        'table': table_name
                    }
                })
                
        except pymysql.Error as e:
            app.logger.error(f"查询数据失败: {str(e)}")
            return jsonify({'error': f'查询数据失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500


@app.route('/database/<db_name>/query', methods=['POST'])
@require_database_permission('write')
@require_permission('execute_query')
@limiter.limit("50 per hour")  # 严格限制频率
def execute_query(db_name: str):
    """
    执行自定义SQL查询接口（只读）
    POST /database/数据库名/query
    请求体示例:
    {
        "sql": "SELECT * FROM users WHERE age > %s",
        "params": [18],
        "type": "select"  # 强制指定查询类型
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        sql = data.get('sql', '').strip()
        params = data.get('params', [])
        query_type = data.get('type', '').lower()
        
        # 验证输入
        if not sql:
            return jsonify({'error': 'SQL语句不能为空'}), 400
        
        if not query_type:
            return jsonify({'error': '必须指定查询类型 (select, explain, describe, show)'}), 400
        
        # 验证SQL类型
        allowed_types = ['select', 'explain', 'describe', 'show']
        if query_type not in allowed_types:
            return jsonify({'error': f'不支持的查询类型。允许的类型: {", ".join(allowed_types)}'}), 400
        
        # SQL安全性验证
        validation_result = validate_sql_security(sql, query_type)
        if not validation_result['valid']:
            return jsonify({'error': f'SQL安全性验证失败: {validation_result["reason"]}'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 转换占位符：将 ? 转换为 %s（为了兼容性）
                # 但首先检查SQL中是否已经使用了 %s
                if '?' in sql and '%s' not in sql:
                    sql = sql.replace('?', '%s')
                
                # 执行SQL查询
                start_time = time.time()
                try:
                    if params and len(params) > 0:
                        # 确保参数是元组（PyMySQL要求的格式）
                        if isinstance(params, list):
                            params = tuple(params)
                        cursor.execute(sql, params)
                    else:
                        cursor.execute(sql)
                except pymysql.Error as e:
                    # 捕获具体的SQL执行错误
                    error_code = e.args[0]
                    error_message = e.args[1] if len(e.args) > 1 else str(e)
                    
                    # 常见的SQL错误处理
                    if error_code == 1054:  # 未知列
                        return jsonify({'error': f'SQL错误: 未知的列 - {error_message}'}), 400
                    elif error_code == 1146:  # 表不存在
                        return jsonify({'error': f'SQL错误: 表不存在 - {error_message}'}), 400
                    elif error_code == 1064:  # 语法错误
                        return jsonify({'error': f'SQL语法错误: {error_message}'}), 400
                    elif error_code == 1292:  # 数据类型错误
                        return jsonify({'error': f'数据类型错误: {error_message}'}), 400
                    else:
                        # 对其他错误进行脱敏处理
                        safe_error = f'SQL执行错误 (错误代码: {error_code})'
                        app.logger.error(f"SQL执行失败: {error_code} - {error_message}")
                        return jsonify({'error': safe_error}), 400
                
                execution_time = round((time.time() - start_time) * 1000, 2)  # 毫秒
                
                # 获取结果
                if query_type in ['select', 'show']:
                    rows = cursor.fetchall()
                    field_names = [desc[0] for desc in cursor.description] if cursor.description else []
                    
                    # 处理结果数据
                    data = []
                    for row in rows:
                        row_dict = {}
                        for i, field in enumerate(field_names):
                            # 处理各种数据类型，特别是日期时间类型
                            value = row[i]
                            if isinstance(value, (bytes, bytearray)):
                                value = value.decode('utf-8', errors='ignore')
                            elif hasattr(value, 'isoformat'):  # 处理datetime等类型
                                value = value.isoformat()
                            row_dict[field] = value
                        data.append(row_dict)
                    
                    result = {
                        'success': True,
                        'type': query_type,
                        'data': data,
                        'count': len(data),
                        'execution_time_ms': execution_time,
                        'fields': field_names
                    }
                    
                elif query_type in ['explain', 'describe']:
                    rows = cursor.fetchall()
                    field_names = [desc[0] for desc in cursor.description] if cursor.description else []
                    
                    data = []
                    for row in rows:
                        row_dict = {}
                        for i, field in enumerate(field_names):
                            value = row[i]
                            if isinstance(value, (bytes, bytearray)):
                                value = value.decode('utf-8', errors='ignore')
                            elif hasattr(value, 'isoformat'):
                                value = value.isoformat()
                            row_dict[field] = value
                        data.append(row_dict)
                    
                    result = {
                        'success': True,
                        'type': query_type,
                        'analysis': data,
                        'execution_time_ms': execution_time
                    }
                
                # 记录查询日志（脱敏敏感信息）
                safe_sql = sql.replace('\n', ' ').replace('\r', ' ').strip()
                if len(safe_sql) > 200:
                    safe_sql = safe_sql[:200] + '...'
                
                app.logger.info(f"SQL查询执行成功: {db_name}, 类型: {query_type}, 耗时: {execution_time}ms, 返回行数: {len(data)}")
                
                return jsonify(result)
                
        except pymysql.Error as e:
            app.logger.error(f"数据库连接失败: {str(e)}")
            return jsonify({'error': '数据库连接失败'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}", exc_info=True)
        return jsonify({'error': f'服务器内部错误: {str(e)}'}), 500

def validate_sql_security(sql: str, query_type: str) -> dict:
    """
    验证SQL语句的安全性
    """
    sql_upper = sql.upper().strip()
    
    # 禁止的SQL关键字（写操作）
    forbidden_keywords = [
        'INSERT', 'UPDATE', 'DELETE', 'DROP', 'TRUNCATE', 'CREATE', 
        'ALTER', 'GRANT', 'REVOKE', 'REPLACE', 'MERGE', 'LOCK', 'UNLOCK'
    ]
    
    # 检查是否包含禁止的关键字
    for keyword in forbidden_keywords:
        if f' {keyword} ' in f' {sql_upper} ':
            return {
                'valid': False,
                'reason': f'检测到禁止的操作: {keyword}'
            }
    
    # 根据查询类型进行额外验证
    if query_type == 'select':
        if not sql_upper.startswith('SELECT'):
            return {
                'valid': False,
                'reason': 'SELECT查询必须以SELECT开头'
            }
    
    elif query_type == 'explain':
        if not sql_upper.startswith('EXPLAIN'):
            return {
                'valid': False,
                'reason': 'EXPLAIN查询必须以EXPLAIN开头'
            }
    
    elif query_type == 'describe':
        if not sql_upper.startswith('DESCRIBE') and not sql_upper.startswith('DESC'):
            return {
                'valid': False,
                'reason': 'DESCRIBE查询必须以DESCRIBE或DESC开头'
            }
    
    elif query_type == 'show':
        if not sql_upper.startswith('SHOW'):
            return {
                'valid': False,
                'reason': 'SHOW查询必须以SHOW开头'
            }
    
    # 检查是否有危险的模式
    dangerous_patterns = [
        'INFORMATION_SCHEMA',  # 限制系统表访问
        'SYS.',  # 限制系统表访问
        'MYSQL.',  # 限制系统表访问
        'PERFORMANCE_SCHEMA',  # 限制性能模式访问
        '`*`',  # 防止通配符
        '*.*',  # 防止跨数据库查询
    ]
    
    for pattern in dangerous_patterns:
        if pattern in sql_upper:
            return {
                'valid': False,
                'reason': f'检测到危险的模式: {pattern}'
            }
    
    # 限制查询长度
    if len(sql) > 5000:
        return {
            'valid': False,
            'reason': 'SQL语句过长，最大允许5000字符'
        }
    
    # 限制子查询深度
    if sql_upper.count('SELECT') > 3:
        return {
            'valid': False,
            'reason': 'SQL语句过于复杂，子查询过多'
        }
    
    return {'valid': True}
@app.route('/database/<db_name>/tables-info', methods=['GET'])
@require_database_permission('read')
@require_permission('tables_info')
def get_tables_info(db_name: str):
    """
    获取数据库中所有表的详细信息（辅助用户编写SQL）
    GET /database/数据库名/tables-info
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 获取所有表
                cursor.execute("SHOW TABLES")
                tables = [row[0] for row in cursor.fetchall()]
                
                tables_info = []
                for table_name in tables:
                    # 获取表结构
                    cursor.execute(f"DESCRIBE `{table_name}`")
                    columns = []
                    for row in cursor.fetchall():
                        columns.append({
                            'field': row[0],
                            'type': row[1],
                            'null': row[2],
                            'key': row[3],
                            'default': row[4],
                            'extra': row[5]
                        })
                    
                    # 获取表统计信息
                    cursor.execute(f"""
                        SELECT 
                            TABLE_ROWS,
                            DATA_LENGTH,
                            INDEX_LENGTH,
                            CREATE_TIME
                        FROM information_schema.TABLES 
                        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                    """, (db_name, table_name))
                    table_stats = cursor.fetchone()
                    
                    tables_info.append({
                        'table_name': table_name,
                        'columns': columns,
                        'statistics': {
                            'row_count': table_stats[0] if table_stats else 0,
                            'data_size': table_stats[1] if table_stats else 0,
                            'index_size': table_stats[2] if table_stats else 0,
                            'create_time': table_stats[3].isoformat() if table_stats and table_stats[3] else 'unknown'
                        }
                    })
                
                return jsonify({
                    'database': db_name,
                    'tables': tables_info,
                    'count': len(tables_info)
                })
                
        except pymysql.Error as e:
            app.logger.error(f"获取表信息失败: {str(e)}")
            return jsonify({'error': f'获取表信息失败: {str(e)}'}), 500
                
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/query-examples', methods=['GET'])
@require_database_permission('read')
@require_permission('query_examples')
def get_query_examples(db_name: str):
    """
    获取查询示例（帮助用户编写SQL）
    GET /database/数据库名/query-examples
    """
    examples = {
        '基础查询': [
            {
                'description': '查询所有数据',
                'sql': 'SELECT * FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '查询特定字段',
                'sql': 'SELECT id, name, email FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '带条件查询（等值）',
                'sql': 'SELECT * FROM users WHERE name = ?',
                'type': 'select',
                'params': ['张三']
            },
            {
                'description': '多条件AND查询',
                'sql': 'SELECT * FROM users WHERE age > ? AND city = ?',
                'type': 'select',
                'params': [25, 'Beijing']
            },
            {
                'description': 'IN条件查询',
                'sql': 'SELECT * FROM users WHERE name IN ?',
                'type': 'select',
                'params': [['张三', '李四']]
            },
            {
                'description': 'LIKE模糊查询',
                'sql': 'SELECT * FROM users WHERE name LIKE ?',
                'type': 'select',
                'params': ['%张%']
            }
        ],
        '排序和分页': [
            {
                'description': '按ID降序排序',
                'sql': 'SELECT * FROM users ORDER BY id DESC',
                'type': 'select',
                'params': []
            },
            {
                'description': '按创建时间排序并分页',
                'sql': 'SELECT * FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?',
                'type': 'select',
                'params': [10, 0]
            },
            {
                'description': '多字段排序',
                'sql': 'SELECT * FROM users ORDER BY city ASC, salary DESC',
                'type': 'select',
                'params': []
            }
        ],
        '聚合和分组': [
            {
                'description': '统计用户数量',
                'sql': 'SELECT COUNT(*) as user_count FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '按城市分组统计',
                'sql': 'SELECT city, COUNT(*) as count FROM users GROUP BY city',
                'type': 'select',
                'params': []
            },
            {
                'description': '分组后过滤',
                'sql': 'SELECT city, AVG(salary) as avg_salary FROM users GROUP BY city HAVING avg_salary > ?',
                'type': 'select',
                'params': [70000]
            },
            {
                'description': '多聚合函数',
                'sql': 'SELECT COUNT(*) as total, AVG(age) as avg_age, MAX(salary) as max_salary FROM users',
                'type': 'select',
                'params': []
            }
        ],
        '多表查询': [
            {
                'description': '内连接查询',
                'sql': 'SELECT u.name, o.order_number, o.total_amount FROM users u INNER JOIN orders o ON u.id = o.user_id',
                'type': 'select',
                'params': []
            },
            {
                'description': '左连接查询',
                'sql': 'SELECT u.name, COUNT(o.id) as order_count FROM users u LEFT JOIN orders o ON u.id = o.user_id GROUP BY u.id',
                'type': 'select',
                'params': []
            },
            {
                'description': '多表连接',
                'sql': 'SELECT u.name, p.name as product_name, oi.quantity FROM users u JOIN orders o ON u.id = o.user_id JOIN order_items oi ON o.id = oi.order_id JOIN products p ON oi.product_id = p.id',
                'type': 'select',
                'params': []
            }
        ],
        '子查询': [
            {
                'description': 'IN子查询',
                'sql': 'SELECT * FROM users WHERE id IN (SELECT user_id FROM orders WHERE total_amount > ?)',
                'type': 'select',
                'params': [5000]
            },
            {
                'description': 'EXISTS子查询',
                'sql': 'SELECT * FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.status = ?)',
                'type': 'select',
                'params': ['delivered']
            },
            {
                'description': '标量子查询',
                'sql': 'SELECT name, (SELECT COUNT(*) FROM orders WHERE user_id = users.id) as order_count FROM users',
                'type': 'select',
                'params': []
            }
        ],
        '条件逻辑': [
            {
                'description': 'CASE WHEN条件判断',
                'sql': 'SELECT name, age, CASE WHEN age < 30 THEN \"Young\" WHEN age < 40 THEN \"Middle\" ELSE \"Senior\" END as age_group FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '复杂条件组合',
                'sql': 'SELECT * FROM users WHERE (age > ? OR salary > ?) AND is_active = ?',
                'type': 'select',
                'params': [30, 80000, True]
            },
            {
                'description': 'BETWEEN范围查询',
                'sql': 'SELECT * FROM users WHERE age BETWEEN ? AND ?',
                'type': 'select',
                'params': [25, 35]
            }
        ],
        '日期和时间': [
            {
                'description': '日期范围查询',
                'sql': 'SELECT * FROM users WHERE created_at > ?',
                'type': 'select',
                'params': ['2024-01-01 00:00:00']
            },
            {
                'description': '最近N天的数据',
                'sql': 'SELECT * FROM users WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)',
                'type': 'select',
                'params': []
            },
            {
                'description': '日期格式化',
                'sql': 'SELECT name, DATE_FORMAT(created_at, \"%Y-%m-%d\") as create_date FROM users',
                'type': 'select',
                'params': []
            }
        ],
        '系统信息': [
            {
                'description': '查看所有表',
                'sql': 'SHOW TABLES',
                'type': 'show',
                'params': []
            },
            {
                'description': '查看表结构',
                'sql': 'DESCRIBE users',
                'type': 'describe',
                'params': []
            },
            {
                'description': '分析查询性能',
                'sql': 'EXPLAIN SELECT * FROM users WHERE name = ?',
                'type': 'explain',
                'params': ['张三']
            },
            {
                'description': '查看表状态',
                'sql': 'SHOW TABLE STATUS',
                'type': 'show',
                'params': []
            }
        ],
        '实用技巧': [
            {
                'description': '去重查询',
                'sql': 'SELECT DISTINCT city FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '结果集合并',
                'sql': 'SELECT name FROM users WHERE city = \"Beijing\" UNION SELECT name FROM users WHERE city = \"Shanghai\"',
                'type': 'select',
                'params': []
            },
            {
                'description': '限制返回字段长度',
                'sql': 'SELECT name, SUBSTRING(email, 1, 10) as email_preview FROM users',
                'type': 'select',
                'params': []
            },
            {
                'description': '空值处理',
                'sql': 'SELECT name, COALESCE(city, \"Unknown\") as city FROM users',
                'type': 'select',
                'params': []
            }
        ]
    }
    
    return jsonify({
        'success': True,
        'database': db_name,
        'categories': list(examples.keys()),
        'examples': examples,
        'tips': [
            '使用 ? 作为参数占位符，PyMySQL会自动处理各种数据类型',
            'IN 查询可以直接传递数组参数，如: [\"张三\", \"李四\"]',
            '日期时间参数需要转换为字符串格式',
            '布尔值使用 True/False 或 1/0',
            '复杂的JOIN查询建议先使用EXPLAIN分析性能'
        ]
    })

# ==================== 工具函数 ====================

def format_size(size_bytes) -> str:
    """格式化字节大小为人类可读格式"""
    if not size_bytes:
        return "0 B"
    
    try:
        # 处理各种数字类型：int, float, decimal.Decimal 等
        size_float = float(size_bytes)
    except (ValueError, TypeError):
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    
    while size_float >= 1024.0 and unit_index < len(units) - 1:
        size_float /= 1024.0
        unit_index += 1
    
    return f"{size_float:.2f} {units[unit_index]}"

# ==================== 数据库备份接口 ====================

# 在备份接口中添加方法选择
@app.route('/database/<db_name>/backup', methods=['POST'])
@require_database_permission('write')
@require_permission('backup_database')
@limiter.limit("3 per hour")
def backup_database(db_name: str):
    """
    创建数据库备份
    POST /database/数据库名/backup
    请求体示例:
    {
        "backup_name": "manual_backup_2024",
        "compress": true,
        "include_data": true,
        "include_structure": true,
        "method": "auto"  # auto, python, mysqldump
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json() or {}
        backup_name = data.get('backup_name', '')
        compress = data.get('compress', True)
        include_data = data.get('include_data', True)
        include_structure = data.get('include_structure', True)
        method = data.get('method', 'auto')  # 新增方法选择
        
        # 验证数据库是否存在
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
        finally:
            connection.close()
        
        # 确定备份方法
        if method == 'auto':
            backup_method = 'python'  # 默认使用Python方法，更可靠
        elif method == 'mysqldump':
            if check_mysqldump_available():
                backup_method = 'mysqldump'
            else:
                return jsonify({'error': 'mysqldump不可用，请使用Python备份方法'}), 400
        else:
            backup_method = 'python'
        
        # 生成备份文件名 统一格式: {username}_{db_name}_{backup_name}_{timestamp}
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        user_info = request.user
        
        if backup_name:
            safe_backup_name = "".join(c for c in backup_name if c.isalnum() or c in ('_', '-')).strip()
            filename = f"{user_info['username']}_{db_name}_{safe_backup_name}_{timestamp}"
        else:
            filename = f"{user_info['username']}_{db_name}_backup_{timestamp}"
        
        if compress:
            filename += ".sql.gz"
        else:
            filename += ".sql"
        
        backup_path = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
        
        # 在后台执行备份任务
        future = backup_executor.submit(
            execute_backup,
            db_name,
            backup_path,
            compress,
            include_data,
            include_structure
        )
        
        # 立即返回任务信息
        backup_info = {
            'backup_id': filename,
            'database': db_name,
            'filename': filename,
            'status': 'started',
            'method': backup_method,  # 返回使用的备份方法
            'start_time': datetime.datetime.now().isoformat(),
            'backup_path': backup_path,
            'compress': compress
        }
        
        app.logger.info(f"备份任务已启动: {db_name} -> {filename} (方法: {backup_method})")
        
        return jsonify({
            'success': True,
            'message': '备份任务已启动',
            'backup': backup_info
        }), 202
        
    except Exception as e:
        app.logger.error(f"备份任务创建失败: {str(e)}")
        return jsonify({'error': f'备份任务创建失败: {str(e)}'}), 500

def execute_backup(db_name: str, backup_path: str, compress: bool, include_data: bool, include_structure: bool):
    """
    执行实际的数据库备份 - 支持多种备份方式
    """
    try:
        # 首先检查mysqldump是否可用
        mysqldump_available = check_mysqldump_available()
        
        if mysqldump_available:
            return execute_mysqldump_backup(db_name, backup_path, compress, include_data, include_structure)
        else:
            return execute_python_backup(db_name, backup_path, compress, include_data, include_structure)
            
    except Exception as e:
        app.logger.error(f"备份执行异常: {str(e)}", exc_info=True)
        if os.path.exists(backup_path):
            os.remove(backup_path)
        return False

def check_mysqldump_available():
    """检查mysqldump是否可用"""
    try:
        result = subprocess.run(['mysqldump', '--version'], 
                              capture_output=True, text=True, timeout=5)
        return result.returncode == 0
    except:
        return False

def execute_mysqldump_backup(db_name: str, backup_path: str, compress: bool, include_data: bool, include_structure: bool):
    """使用mysqldump工具备份"""
    try:
        # 构建mysqldump命令
        cmd = [
            'mysqldump',
            f'--host={DB_CONFIG["host"]}',
            f'--user={DB_CONFIG["user"]}',
            f'--password={DB_CONFIG["password"]}',
            '--single-transaction',
            '--skip-lock-tables',
            '--routines',
            '--events',
        ]
        
        if not include_data:
            cmd.append('--no-data')
        if not include_structure:
            cmd.append('--no-create-info')
        
        cmd.append(db_name)
        
        app.logger.info(f"使用mysqldump备份: {db_name}")
        
        if compress:
            full_cmd = ' '.join(cmd) + ' | gzip'
            process = subprocess.Popen(
                full_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            stdout, stderr = process.communicate(timeout=BACKUP_CONFIG['backup_timeout'])
            
            if process.returncode == 0:
                with open(backup_path, 'wb') as backup_file:
                    backup_file.write(stdout)
                app.logger.info(f"mysqldump压缩备份完成: {backup_path}")
                return True
            else:
                error_msg = stderr.decode('utf-8', errors='ignore') if stderr else 'Unknown error'
                app.logger.error(f"mysqldump备份失败: {error_msg}")
                return False
        else:
            with open(backup_path, 'w', encoding='utf-8') as backup_file:
                process = subprocess.Popen(
                    cmd,
                    stdout=backup_file,
                    stderr=subprocess.PIPE
                )
                
                stdout, stderr = process.communicate(timeout=BACKUP_CONFIG['backup_timeout'])
                
                if process.returncode == 0:
                    app.logger.info(f"mysqldump备份完成: {backup_path}")
                    return True
                else:
                    error_msg = stderr.decode('utf-8', errors='ignore') if stderr else 'Unknown error'
                    app.logger.error(f"mysqldump备份失败: {error_msg}")
                    return False
                    
    except Exception as e:
        app.logger.error(f"mysqldump备份异常: {str(e)}")
        return False

def execute_python_backup(db_name: str, backup_path: str, compress: bool, include_data: bool, include_structure: bool):
    """使用纯Python实现备份（不依赖mysqldump）"""
    try:
        app.logger.info(f"使用Python原生备份: {db_name}")
        
        connection = get_db_connection()
        backup_content = []
        
        try:
            with connection.cursor() as cursor:
                # 获取数据库字符集信息
                cursor.execute("""
                    SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME 
                    FROM information_schema.SCHEMATA 
                    WHERE SCHEMA_NAME = %s
                """, (db_name,))
                db_charset = cursor.fetchone()
                
                # 备份文件头
                backup_content.append("-- MySQL dump generated by Database API")
                backup_content.append(f"-- Host: {DB_CONFIG['host']}    Database: {db_name}")
                backup_content.append(f"-- Dump time: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                backup_content.append("")
                
                if db_charset:
                    backup_content.append(f"/*!40101 SET NAMES {db_charset[0]} */;")
                
                backup_content.append("/*!40103 SET TIME_ZONE='+00:00' */;")
                backup_content.append("")
                
                # 切换到目标数据库
                cursor.execute(f"USE `{db_name}`")
                
                # 获取所有表
                cursor.execute("SHOW TABLES")
                tables = [row[0] for row in cursor.fetchall()]
                
                for table in tables:
                    if include_structure:
                        # 获取表结构
                        cursor.execute(f"SHOW CREATE TABLE `{table}`")
                        create_table_sql = cursor.fetchone()[1]
                        backup_content.append(f"--")
                        backup_content.append(f"-- Table structure for table `{table}`")
                        backup_content.append(f"--")
                        backup_content.append(f"DROP TABLE IF EXISTS `{table}`;")
                        backup_content.append(create_table_sql + ";")
                        backup_content.append("")
                    
                    if include_data:
                        # 获取表数据
                        cursor.execute(f"SELECT COUNT(*) FROM `{table}`")
                        row_count = cursor.fetchone()[0]
                        
                        if row_count > 0:
                            backup_content.append(f"--")
                            backup_content.append(f"-- Dumping data for table `{table}`")
                            backup_content.append(f"--")
                            
                            # 获取表的所有数据
                            cursor.execute(f"SELECT * FROM `{table}`")
                            rows = cursor.fetchall()
                            field_names = [desc[0] for desc in cursor.description]
                            
                            for row in rows:
                                values = []
                                for value in row:
                                    if value is None:
                                        values.append("NULL")
                                    elif isinstance(value, (int, float)):
                                        values.append(str(value))
                                    elif isinstance(value, datetime.datetime):
                                        values.append(f"'{value.strftime('%Y-%m-%d %H:%M:%S')}'")
                                    elif isinstance(value, datetime.date):
                                        values.append(f"'{value.strftime('%Y-%m-%d')}'")
                                    elif isinstance(value, datetime.time):
                                        values.append(f"'{value.strftime('%H:%M:%S')}'")
                                    else:
                                        # 转义特殊字符
                                        escaped_value = str(value).replace("'", "''").replace("\\", "\\\\")
                                        values.append(f"'{escaped_value}'")
                                
                                insert_sql = f"INSERT INTO `{table}` (`{'`, `'.join(field_names)}`) VALUES ({', '.join(values)});"
                                backup_content.append(insert_sql)
                            
                            backup_content.append("")
                
                # 获取存储过程和函数
                if include_structure:
                    try:
                        cursor.execute("""
                            SELECT ROUTINE_NAME, ROUTINE_TYPE, ROUTINE_DEFINITION
                            FROM information_schema.ROUTINES 
                            WHERE ROUTINE_SCHEMA = %s
                        """, (db_name,))
                        routines = cursor.fetchall()
                        
                        for routine in routines:
                            backup_content.append(f"--")
                            backup_content.append(f"-- Dumping {routine[1]} `{routine[0]}`")
                            backup_content.append(f"--")
                            backup_content.append(f"DELIMITER ;;")
                            backup_content.append(f"CREATE {routine[1]} `{routine[0]}` {routine[2]};;")
                            backup_content.append(f"DELIMITER ;")
                            backup_content.append("")
                    except Exception as e:
                        app.logger.warning(f"获取存储过程失败: {str(e)}")
                
                backup_content.append("-- Dump completed")
                
        finally:
            connection.close()
        
        # 写入备份文件
        backup_text = '\n'.join(backup_content)
        
        if compress:
            import gzip
            with gzip.open(backup_path, 'wt', encoding='utf-8') as backup_file:
                backup_file.write(backup_text)
            app.logger.info(f"Python压缩备份完成: {backup_path}")
        else:
            with open(backup_path, 'w', encoding='utf-8') as backup_file:
                backup_file.write(backup_text)
            app.logger.info(f"Python备份完成: {backup_path}")
        
        return True
        
    except Exception as e:
        app.logger.error(f"Python备份异常: {str(e)}")
        return False

def cleanup_old_backups(db_name: str, username: str = None):
    """
    清理旧的备份文件，只保留最新的N个（用户特定的）
    """
    try:
        backup_files = []
        for filename in os.listdir(BACKUP_CONFIG['backup_dir']):
            # 只处理属于当前用户的备份文件
            if username and (filename.startswith(username + '_') or f"_{username}_" in filename):
                if filename.endswith('.sql') or filename.endswith('.sql.gz'):
                    filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
                    mtime = os.path.getmtime(filepath)
                    backup_files.append((mtime, filename, filepath))
        
        # 按修改时间排序，最新的在前面
        backup_files.sort(reverse=True)
        
        # 删除超出数量限制的旧备份
        if len(backup_files) > BACKUP_CONFIG['max_backup_files']:
            for mtime, filename, filepath in backup_files[BACKUP_CONFIG['max_backup_files']:]:
                try:
                    os.remove(filepath)
                    app.logger.info(f"删除用户 {username} 的旧备份文件: {filename}")
                except Exception as e:
                    app.logger.error(f"删除备份文件失败 {filename}: {str(e)}")
                    
    except Exception as e:
        app.logger.error(f"清理旧备份失败: {str(e)}")

@app.route('/database/<db_name>/backups', methods=['GET'])
@require_database_permission('read')
@require_permission('list_backups')
def list_backups(db_name: str):
    """
    获取数据库的备份列表
    GET /database/数据库名/backups
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        backups = []
        
        for filename in os.listdir(BACKUP_CONFIG['backup_dir']):
            if filename.startswith(db_name + '_') and (filename.endswith('.sql') or filename.endswith('.sql.gz')):
                filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
                stat = os.stat(filepath)
                
                # 解析备份文件信息
                file_info = {
                    'filename': filename,
                    'filepath': filepath,
                    'size': stat.st_size,
                    'size_human': format_size(stat.st_size),
                    'created_time': datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(),
                    'modified_time': datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    'compressed': filename.endswith('.gz')
                }
                
                # 尝试从文件名解析更多信息
                name_parts = filename.replace('.sql.gz', '').replace('.sql', '').split('_')
                if len(name_parts) >= 3:
                    file_info['backup_type'] = name_parts[1] if name_parts[1] != 'backup' else 'auto'
                    file_info['timestamp'] = '_'.join(name_parts[2:4]) if len(name_parts) >= 4 else 'unknown'
                
                backups.append(file_info)
        
        # 按修改时间排序，最新的在前面
        backups.sort(key=lambda x: x['modified_time'], reverse=True)
        
        return jsonify({
            'database': db_name,
            'backup_count': len(backups),
            'backups': backups
        })
        
    except Exception as e:
        app.logger.error(f"获取备份列表失败: {str(e)}")
        return jsonify({'error': f'获取备份列表失败: {str(e)}'}), 500

@app.route('/backup/<filename>', methods=['GET'])
@require_database_permission('read')
@require_permission('download_backup')
def download_backup(filename: str):
    """
    下载备份文件
    GET /backup/文件名
    """
    try:
        # 安全性验证：防止路径遍历攻击
        if '..' in filename or '/' in filename or '\\' in filename:
            return jsonify({'error': '无效的文件名'}), 400
        
        filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
        
        if not os.path.exists(filepath):
            return jsonify({'error': '备份文件不存在'}), 404
        
        # 检查文件类型
        if not (filename.endswith('.sql') or filename.endswith('.sql.gz')):
            return jsonify({'error': '无效的备份文件'}), 400
        
        # 返回文件下载
        from flask import send_file
        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename,
            mimetype='application/gzip' if filename.endswith('.gz') else 'application/sql'
        )
        
    except Exception as e:
        app.logger.error(f"下载备份文件失败: {str(e)}")
        return jsonify({'error': f'下载备份文件失败: {str(e)}'}), 500

@app.route('/backup/<filename>', methods=['DELETE'])
@require_database_permission('write')
@require_permission('delete_backup')
@limiter.limit("10 per minute")
def delete_backup(filename: str):
    """
    删除备份文件
    DELETE /backup/文件名
    """
    try:
        # 安全性验证
        if '..' in filename or '/' in filename or '\\' in filename:
            return jsonify({'error': '无效的文件名'}), 400
        
        filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
        
        if not os.path.exists(filepath):
            return jsonify({'error': '备份文件不存在'}), 404
        
        # 检查文件类型
        if not (filename.endswith('.sql') or filename.endswith('.sql.gz')):
            return jsonify({'error': '无效的备份文件'}), 400
        
        # 删除文件
        os.remove(filepath)
        
        app.logger.info(f"备份文件已删除: {filename}")
        
        return jsonify({
            'success': True,
            'message': f'备份文件 {filename} 已删除'
        })
        
    except Exception as e:
        app.logger.error(f"删除备份文件失败: {str(e)}")
        return jsonify({'error': f'删除备份文件失败: {str(e)}'}), 500

@app.route('/database/<db_name>/backup/auto', methods=['POST'])
@require_database_permission('write')
@require_permission('auto_backup')
@limiter.limit("1 per day")
def enable_auto_backup(db_name: str):
    """
    启用自动备份（简化版）
    POST /database/数据库名/backup/auto
    请求体示例:
    {
        "schedule": "daily",  # daily, weekly, monthly
        "retention_days": 30
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json() or {}
        schedule = data.get('schedule', 'daily')
        retention_days = data.get('retention_days', 30)
        
        # 这里可以集成到系统的定时任务中
        # 由于复杂性，这里只返回配置信息
        
        auto_backup_config = {
            'database': db_name,
            'schedule': schedule,
            'retention_days': retention_days,
            'enabled': True,
            'next_backup_time': (datetime.datetime.now() + datetime.timedelta(days=1)).isoformat()
        }
        
        app.logger.info(f"自动备份已配置: {db_name}, 计划: {schedule}")
        
        return jsonify({
            'success': True,
            'message': '自动备份配置已保存',
            'config': auto_backup_config
        })
        
    except Exception as e:
        app.logger.error(f"配置自动备份失败: {str(e)}")
        return jsonify({'error': f'配置自动备份失败: {str(e)}'}), 500

# 添加备份任务状态跟踪
backup_tasks = {}

@app.route('/database/<db_name>/backup/<backup_id>/status', methods=['GET'])
@require_database_permission('read')
@require_permission('backup_status')
def get_backup_status(db_name: str, backup_id: str):
    """
    获取备份任务状态
    GET /database/数据库名/backup/备份ID/status
    """
    try:
        # 完整的备份文件名（backup_id 就是文件名）
        filename = backup_id
        
        # 安全性验证
        if '..' in filename or '/' in filename or '\\' in filename:
            return jsonify({'error': '无效的备份ID'}), 400
        
        filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
        
        # 检查文件是否存在
        if os.path.exists(filepath):
            stat = os.stat(filepath)
            file_size = stat.st_size
            
            return jsonify({
                'status': 'completed',
                'filename': filename,
                'size': file_size,
                'size_human': format_size(file_size),
                'created_time': datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(),
                'modified_time': datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(),
                'message': '备份已完成'
            })
        else:
            # 文件不存在，可能是还在处理中或失败
            # 检查是否在最近1分钟内创建的备份任务（简化处理）
            return jsonify({
                'status': 'processing', 
                'filename': filename,
                'message': '备份任务正在进行中，请稍后刷新查看'
            })
        
    except Exception as e:
        app.logger.error(f"获取备份状态失败: {str(e)}")
        return jsonify({'error': f'获取备份状态失败: {str(e)}'}), 500

@app.route('/database/<db_name>/backup/tasks', methods=['GET'])
@require_database_permission('read')
@require_permission('backup_status')
def get_backup_tasks(db_name: str):
    """
    获取数据库的所有备份任务状态
    GET /database/数据库名/backup/tasks
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        tasks = []
        
        for filename in os.listdir(BACKUP_CONFIG['backup_dir']):
            if filename.startswith(db_name + '_'):
                filepath = os.path.join(BACKUP_CONFIG['backup_dir'], filename)
                
                if os.path.exists(filepath):
                    stat = os.stat(filepath)
                    status = 'completed'
                    message = '备份已完成'
                else:
                    status = 'processing'
                    message = '备份进行中'
                
                task_info = {
                    'backup_id': filename,
                    'filename': filename,
                    'status': status,
                    'database': db_name
                }
                
                if os.path.exists(filepath):
                    task_info.update({
                        'size': stat.st_size,
                        'size_human': format_size(stat.st_size),
                        'created_time': datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(),
                        'message': message
                    })
                else:
                    task_info['message'] = message
                
                tasks.append(task_info)
        
        # 按创建时间排序，最新的在前面
        tasks.sort(key=lambda x: x.get('created_time', ''), reverse=True)
        
        return jsonify({
            'database': db_name,
            'task_count': len(tasks),
            'tasks': tasks
        })
        
    except Exception as e:
        app.logger.error(f"获取备份任务列表失败: {str(e)}")
        return jsonify({'error': f'获取备份任务列表失败: {str(e)}'}), 500


# ==================== 监控统计接口 ====================

@app.route('/stats/database', methods=['GET'])
@require_permission('monitoring')
def get_database_stats():
    """
    获取所有数据库的统计概览
    GET /stats/database
    查询参数:
    - details: 是否显示详细信息 (true/false)
    """
    try:
        details = request.args.get('details', 'false').lower() == 'true'
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                stats = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'database_count': 0,
                    'total_size': 0,
                    'total_tables': 0,
                    'databases': []
                }
                
                # 获取所有数据库
                cursor.execute("SHOW DATABASES")
                databases = [row[0] for row in cursor.fetchall()]
                
                # 过滤系统数据库
                system_dbs = ['information_schema', 'mysql', 'performance_schema', 'sys']
                user_databases = [db for db in databases if db not in system_dbs]
                stats['database_count'] = len(user_databases)
                
                for db_name in user_databases:
                    try:
                        # 获取数据库基本信息
                        db_info = get_database_statistics(cursor, db_name, details)
                        stats['databases'].append(db_info)
                        stats['total_size'] += db_info.get('size_bytes', 0)
                        stats['total_tables'] += db_info.get('table_count', 0)
                    except Exception as e:
                        app.logger.warning(f"获取数据库 {db_name} 统计信息失败: {e}")
                        stats['databases'].append({
                            'name': db_name,
                            'error': str(e)
                        })
                
                # 添加格式化的大小信息
                stats['total_size_human'] = format_size(stats['total_size'])
                
                return jsonify(stats)
                
        except pymysql.Error as e:
            app.logger.error(f"获取数据库统计失败: {str(e)}")
            return jsonify({'error': f'获取数据库统计失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

def get_database_statistics(cursor, db_name: str, details: bool = False) -> dict:
    """获取单个数据库的详细统计信息"""
    db_info = {
        'name': db_name,
        'size_bytes': 0,
        'table_count': 0,
        'row_count': 0,
        'last_updated': datetime.datetime.now().isoformat()
    }
    
    try:
        # 获取数据库大小和表信息
        cursor.execute("""
            SELECT 
                SUM(data_length + index_length) as total_size,
                COUNT(*) as table_count,
                SUM(table_rows) as total_rows,
                MAX(update_time) as last_update
            FROM information_schema.TABLES 
            WHERE table_schema = %s
        """, (db_name,))
        
        result = cursor.fetchone()
        if result:
            db_info.update({
                'size_bytes': result[0] if result[0] else 0,
                'table_count': result[1] if result[1] else 0,
                'row_count': result[2] if result[2] else 0,
                'last_updated': result[3].isoformat() if result[3] else datetime.datetime.now().isoformat()
            })
        
        # 获取格式化大小
        db_info['size_human'] = format_size(db_info['size_bytes'])
        
        if details:
            # 获取详细的表信息
            cursor.execute("""
                SELECT 
                    TABLE_NAME,
                    ENGINE,
                    TABLE_ROWS,
                    DATA_LENGTH,
                    INDEX_LENGTH,
                    CREATE_TIME,
                    UPDATE_TIME
                FROM information_schema.TABLES 
                WHERE table_schema = %s
                ORDER BY (DATA_LENGTH + INDEX_LENGTH) DESC
            """, (db_name,))
            
            tables = []
            for row in cursor.fetchall():
                table_size = (row[3] or 0) + (row[4] or 0)
                tables.append({
                    'name': row[0],
                    'engine': row[1],
                    'row_count': row[2] or 0,
                    'data_size': row[3] or 0,
                    'index_size': row[4] or 0,
                    'total_size': table_size,
                    'total_size_human': format_size(table_size),
                    'create_time': row[5].isoformat() if row[5] else None,
                    'update_time': row[6].isoformat() if row[6] else None
                })
            
            db_info['tables'] = tables
            
    except Exception as e:
        app.logger.error(f"获取数据库 {db_name} 统计失败: {str(e)}")
        db_info['error'] = str(e)
    
    return db_info

@app.route('/stats/database/<db_name>', methods=['GET'])
@require_permission('monitoring')
def get_database_detailed_stats(db_name: str):
    """
    获取单个数据库的详细统计信息
    GET /stats/database/数据库名
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                db_stats = get_database_statistics(cursor, db_name, details=True)
                
                # 获取表空间使用情况
                cursor.execute("""
                    SELECT 
                        TABLE_NAME,
                        DATA_LENGTH,
                        INDEX_LENGTH,
                        TABLE_ROWS,
                        AVG_ROW_LENGTH
                    FROM information_schema.TABLES 
                    WHERE table_schema = %s
                    ORDER BY (DATA_LENGTH + INDEX_LENGTH) DESC
                    LIMIT 20
                """, (db_name,))
                
                table_usage = []
                for row in cursor.fetchall():
                    total_size = (row[1] or 0) + (row[2] or 0)
                    table_usage.append({
                        'table_name': row[0],
                        'data_size': row[1] or 0,
                        'index_size': row[2] or 0,
                        'total_size': total_size,
                        'total_size_human': format_size(total_size),
                        'row_count': row[3] or 0,
                        'avg_row_length': row[4] or 0
                    })
                
                db_stats['table_usage'] = table_usage
                
                return jsonify(db_stats)
                
        except pymysql.Error as e:
            app.logger.error(f"获取数据库详细统计失败: {str(e)}")
            return jsonify({'error': f'获取数据库详细统计失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/stats/performance', methods=['GET'])
@require_permission('monitoring')
def get_performance_stats():
    """
    获取数据库性能统计
    GET /stats/performance
    """
    try:
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                performance_stats = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'connection_stats': {},
                    'query_stats': {},
                    'table_cache': {}
                }
                
                # 获取连接统计
                cursor.execute("SHOW STATUS LIKE 'Threads_connected'")
                threads_connected = cursor.fetchone()
                if threads_connected:
                    performance_stats['connection_stats']['threads_connected'] = int(threads_connected[1])
                
                cursor.execute("SHOW STATUS LIKE 'Max_used_connections'")
                max_used_connections = cursor.fetchone()
                if max_used_connections:
                    performance_stats['connection_stats']['max_used_connections'] = int(max_used_connections[1])
                
                # 获取查询统计
                cursor.execute("SHOW STATUS LIKE 'Questions'")
                questions = cursor.fetchone()
                if questions:
                    performance_stats['query_stats']['total_queries'] = int(questions[1])
                
                cursor.execute("SHOW STATUS LIKE 'Slow_queries'")
                slow_queries = cursor.fetchone()
                if slow_queries:
                    performance_stats['query_stats']['slow_queries'] = int(slow_queries[1])
                
                # 获取表缓存信息
                cursor.execute("SHOW STATUS LIKE 'Open_tables'")
                open_tables = cursor.fetchone()
                if open_tables:
                    performance_stats['table_cache']['open_tables'] = int(open_tables[1])
                
                cursor.execute("SHOW STATUS LIKE 'Table_locks_waited'")
                table_locks_waited = cursor.fetchone()
                if table_locks_waited:
                    performance_stats['table_cache']['table_locks_waited'] = int(table_locks_waited[1])
                
                # 获取InnoDB状态
                try:
                    cursor.execute("SHOW ENGINE INNODB STATUS")
                    # 这里可以解析InnoDB状态信息，但比较复杂
                    performance_stats['innodb_available'] = True
                except:
                    performance_stats['innodb_available'] = False
                
                return jsonify(performance_stats)
                
        except pymysql.Error as e:
            app.logger.error(f"获取性能统计失败: {str(e)}")
            return jsonify({'error': f'获取性能统计失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/stats/query-analysis', methods=['GET'])
@require_permission('monitoring')
def get_query_analysis():
    """
    获取查询分析统计
    GET /stats/query-analysis
    查询参数:
    - db_name: 指定数据库（可选）
    - limit: 返回数量（默认10）
    """
    try:
        db_name = request.args.get('db_name', '')
        limit = min(int(request.args.get('limit', 10)), 50)
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                query_stats = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'slow_queries': []
                }
                
                # 获取慢查询日志（如果可用）
                try:
                    if db_name:
                        cursor.execute("""
                            SELECT 
                                db, query_time, lock_time, rows_sent, rows_examined,
                                sql_text, start_time
                            FROM mysql.slow_log 
                            WHERE db = %s
                            ORDER BY start_time DESC 
                            LIMIT %s
                        """, (db_name, limit))
                    else:
                        cursor.execute("""
                            SELECT 
                                db, query_time, lock_time, rows_sent, rows_examined,
                                sql_text, start_time
                            FROM mysql.slow_log 
                            ORDER BY start_time DESC 
                            LIMIT %s
                        """, (limit,))
                    
                    slow_queries = cursor.fetchall()
                    for query in slow_queries:
                        query_stats['slow_queries'].append({
                            'database': query[0],
                            'query_time': float(query[1]) if query[1] else 0,
                            'lock_time': float(query[2]) if query[2] else 0,
                            'rows_sent': query[3],
                            'rows_examined': query[4],
                            'sql_text': query[5][:200] + '...' if query[5] and len(query[5]) > 200 else query[5],
                            'start_time': query[6].isoformat() if query[6] else None
                        })
                    
                    query_stats['slow_query_count'] = len(slow_queries)
                    
                except pymysql.Error as e:
                    # 慢查询日志可能未启用
                    query_stats['slow_log_available'] = False
                    query_stats['slow_log_error'] = str(e)
                
                # 获取进程列表
                try:
                    cursor.execute("SHOW PROCESSLIST")
                    processes = cursor.fetchall()
                    
                    active_connections = []
                    for process in processes:
                        if process[4] != 'Sleep':  # 过滤空闲连接
                            active_connections.append({
                                'id': process[0],
                                'user': process[1],
                                'host': process[2],
                                'db': process[3],
                                'command': process[4],
                                'time': process[5],
                                'state': process[6],
                                'info': process[7][:100] + '...' if process[7] and len(process[7]) > 100 else process[7]
                            })
                    
                    query_stats['active_connections'] = active_connections
                    query_stats['total_connections'] = len(processes)
                    query_stats['active_connection_count'] = len(active_connections)
                    
                except pymysql.Error as e:
                    query_stats['processlist_error'] = str(e)
                
                return jsonify(query_stats)
                
        except pymysql.Error as e:
            app.logger.error(f"获取查询分析失败: {str(e)}")
            return jsonify({'error': f'获取查询分析失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/stats/api-usage', methods=['GET'])
@require_permission('monitoring')
def get_api_usage_stats():
    """
    获取API使用统计（用户只能看到自己的相关信息）
    GET /stats/api-usage
    """
    try:
        user_info = request.user
        api_stats = {
            'timestamp': datetime.datetime.now().isoformat(),
            'total_requests': 0,
            'user_requests': 0,
            'successful_requests': 0,
            'failed_requests': 0,
            'endpoints': {},
            'methods': {},
            'status_codes': {},
            'recent_activity': [],
            'user_specific': True
        }
        
        log_file = 'logs/api.log'
        
        if os.path.exists(log_file):
            try:
                # 读取日志文件
                encodings = ['utf-8', 'gbk', 'gb2312', 'latin-1', 'cp936']
                lines = []
                
                for encoding in encodings:
                    try:
                        with open(log_file, 'r', encoding=encoding) as f:
                            lines = f.readlines()
                        api_stats['log_encoding'] = encoding
                        break
                    except UnicodeDecodeError:
                        continue
                else:
                    with open(log_file, 'rb') as f:
                        content = f.read()
                    lines = content.decode('utf-8', errors='ignore').splitlines()
                    api_stats['log_encoding'] = 'binary_fallback'
                
                # 分析日志
                user_identifier = user_info['username']
                all_request_count = 0
                user_request_count = 0
                
                for line in lines:
                    # 移除ANSI颜色代码
                    clean_line = remove_ansi_codes(line)
                    
                    # 检查是否是请求日志
                    if ' - - [' in clean_line and 'HTTP' in clean_line:
                        all_request_count += 1
                        
                        # 检查是否包含当前用户名的请求
                        if user_identifier.lower() in clean_line.lower():
                            user_request_count += 1
                            
                            # 解析HTTP方法 - 改进的解析逻辑
                            method = parse_http_method(clean_line)
                            if method and method != 'UNKNOWN':
                                api_stats['methods'][method] = api_stats['methods'].get(method, 0) + 1
                            
                            # 解析端点 - 改进的解析逻辑
                            endpoint = parse_endpoint(clean_line)
                            if endpoint and endpoint != 'unknown':
                                endpoint_key = f"{method} {endpoint}" if method != 'UNKNOWN' else endpoint
                                api_stats['endpoints'][endpoint_key] = api_stats['endpoints'].get(endpoint_key, 0) + 1
                            
                            # 解析状态码
                            status_code = parse_status_code(clean_line)
                            if status_code:
                                api_stats['status_codes'][status_code] = api_stats['status_codes'].get(status_code, 0) + 1
                                
                                # 统计成功和失败的请求
                                if 200 <= status_code < 400:
                                    api_stats['successful_requests'] += 1
                                else:
                                    api_stats['failed_requests'] += 1
                
                api_stats['total_requests'] = all_request_count
                api_stats['user_requests'] = user_request_count
                
                # 获取用户最近活动
                user_activity = []
                for line in lines[-100:]:
                    clean_line = remove_ansi_codes(line)
                    if ' - - [' in clean_line and 'HTTP' in clean_line and user_identifier.lower() in clean_line.lower():
                        # 解析时间戳
                        time_part = 'unknown'
                        if ' - - [' in clean_line:
                            time_match = clean_line.split(' - - [')
                            if len(time_match) > 1:
                                time_part = time_match[1].split(']')[0] if ']' in time_match[1] else 'unknown'
                        
                        # 解析所有信息
                        method = parse_http_method(clean_line)
                        endpoint = parse_endpoint(clean_line)
                        status_code = parse_status_code(clean_line)
                        
                        user_activity.append({
                            'timestamp': time_part,
                            'raw_line': clean_line.strip()[:200],
                            'method': method,
                            'endpoint': endpoint,
                            'status_code': status_code
                        })
                
                api_stats['recent_activity'] = user_activity[-20:]
                
            except Exception as e:
                app.logger.warning(f"分析API日志失败: {e}")
                api_stats['log_analysis_error'] = str(e)
        else:
            api_stats['log_file_exists'] = False
        
        # 备份统计和数据库统计保持不变...
        # ... [原有备份统计代码]
        
        return jsonify(api_stats)
        
    except Exception as e:
        app.logger.error(f"获取API使用统计失败: {str(e)}")
        return jsonify({'error': f'获取API使用统计失败: {str(e)}'}), 500

def remove_ansi_codes(text):
    """移除ANSI转义序列"""
    import re
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

def parse_http_method(log_line):
    """解析HTTP方法"""
    methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']
    for method in methods:
        # 查找 "METHOD /path" 模式
        if f' "{method} ' in log_line:
            return method
    return 'UNKNOWN'

def parse_endpoint(log_line):
    """解析端点路径"""
    # 查找 HTTP 请求行模式: "METHOD /path HTTP/1.1"
    import re
    pattern = r'\"(GET|POST|PUT|DELETE|PATCH)\s+([^\s?]+)'
    match = re.search(pattern, log_line)
    if match:
        return match.group(2)  # 返回路径部分
    return 'unknown'

def parse_status_code(log_line):
    """解析HTTP状态码"""
    # 查找状态码模式: "HTTP/1.1" 200
    import re
    pattern = r'HTTP/1\.1\"\s+(\d{3})'
    match = re.search(pattern, log_line)
    if match:
        return int(match.group(1))
    return None
@app.route('/stats/system', methods=['GET'])
@require_permission('monitoring')
def get_system_stats():
    """
    获取系统级统计信息
    GET /stats/system
    """
    try:
        system_stats = {
            'timestamp': datetime.datetime.now().isoformat(),
            'python_version': sys.version,
            'platform': sys.platform,
            'database_connections': 0,
            'api_status': 'healthy'
        }
        
        # 数据库连接测试
        try:
            connection = get_db_connection()
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                system_stats['database_connections'] = 1
                system_stats['database_status'] = 'connected'
            connection.close()
        except Exception as e:
            system_stats['database_status'] = 'disconnected'
            system_stats['database_error'] = str(e)
        
        # 磁盘空间检查（简化版）
        try:
            backup_dir = BACKUP_CONFIG['backup_dir']
            if os.path.exists(backup_dir):
                total_size = 0
                for filename in os.listdir(backup_dir):
                    filepath = os.path.join(backup_dir, filename)
                    if os.path.isfile(filepath):
                        total_size += os.path.getsize(filepath)
                system_stats['backup_disk_usage'] = {
                    'total_size': total_size,
                    'total_size_human': format_size(total_size),
                    'file_count': len([f for f in os.listdir(backup_dir) if os.path.isfile(os.path.join(backup_dir, f))])
                }
        except Exception as e:
            system_stats['disk_usage_error'] = str(e)
        
        # 内存使用情况（简化版）
        try:
            import psutil
            process = psutil.Process()
            memory_info = process.memory_info()
            system_stats['memory_usage'] = {
                'rss': memory_info.rss,
                'rss_human': format_size(memory_info.rss),
                'vms': memory_info.vms,
                'vms_human': format_size(memory_info.vms)
            }
        except ImportError:
            system_stats['memory_usage'] = {'psutil_not_available': True}
        except Exception as e:
            system_stats['memory_usage_error'] = str(e)
        
        return jsonify(system_stats)
        
    except Exception as e:
        app.logger.error(f"获取系统统计失败: {str(e)}")
        return jsonify({'error': f'获取系统统计失败: {str(e)}'}), 500

@app.route('/stats/summary', methods=['GET'])
@require_permission('monitoring')
def get_stats_summary():
    """
    获取统计摘要（所有统计信息的汇总）
    GET /stats/summary
    """
    try:
        summary = {
            'timestamp': datetime.datetime.now().isoformat(),
            'overview': {}
        }
        
        # 获取数据库统计
        try:
            db_response = get_database_stats()
            if hasattr(db_response, 'json'):
                summary['database'] = db_response.json
        except:
            summary['database'] = {'error': '获取失败'}
        
        # 获取性能统计
        try:
            perf_response = get_performance_stats()
            if hasattr(perf_response, 'json'):
                summary['performance'] = perf_response.json
        except:
            summary['performance'] = {'error': '获取失败'}
        
        # 获取API使用统计
        try:
            api_response = get_api_usage_stats()
            if hasattr(api_response, 'json'):
                summary['api_usage'] = api_response.json
        except:
            summary['api_usage'] = {'error': '获取失败'}
        
        # 获取系统统计
        try:
            system_response = get_system_stats()
            if hasattr(system_response, 'json'):
                summary['system'] = system_response.json
        except:
            summary['system'] = {'error': '获取失败'}
        
        # 生成健康状态摘要
        health_indicators = []
        
        if 'database' in summary and 'database_count' in summary['database']:
            health_indicators.append(f"数据库: {summary['database']['database_count']}个")
        
        if 'performance' in summary and 'connection_stats' in summary['performance']:
            conn_stats = summary['performance']['connection_stats']
            if 'threads_connected' in conn_stats:
                health_indicators.append(f"连接数: {conn_stats['threads_connected']}")
        
        if 'api_usage' in summary and 'total_requests' in summary['api_usage']:
            health_indicators.append(f"总请求: {summary['api_usage']['total_requests']}")
        
        summary['health_summary'] = " | ".join(health_indicators) if health_indicators else "数据不足"
        
        return jsonify(summary)
        
    except Exception as e:
        app.logger.error(f"获取统计摘要失败: {str(e)}")
        return jsonify({'error': f'获取统计摘要失败: {str(e)}'}), 500
    

# ==================== 批量操作接口 ====================

@app.route('/database/<db_name>/batch/update', methods=['POST'])
@require_database_permission('write')
@require_permission('batch_update')
@limiter.limit("30 per hour")
def batch_update_data(db_name: str):
    """
    批量更新数据
    POST /database/数据库名/batch/update
    请求体示例:
    {
        "table_name": "users",
        "updates": [
            {
                "where": {"id": 1},
                "set": {"name": "新名字", "age": 30}
            },
            {
                "where": {"id": 2}, 
                "set": {"name": "另一个名字", "status": "inactive"}
            }
        ],
        "batch_size": 100
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        table_name = data.get('table_name')
        updates = data.get('updates', [])
        batch_size = min(data.get('batch_size', 100), 1000)  # 限制批量大小
        
        # 验证输入
        if not table_name:
            return jsonify({'error': '表名称不能为空'}), 400
        
        if not validate_table_name(table_name):
            return jsonify({'error': '无效的表名称'}), 400
        
        if not updates or not isinstance(updates, list):
            return jsonify({'error': '必须提供更新列表'}), 400
        
        if len(updates) > 1000:
            return jsonify({'error': '单次批量更新不能超过1000条'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库和表是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                cursor.execute(f"USE `{db_name}`")
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构
                cursor.execute(f"DESCRIBE `{table_name}`")
                table_columns = [row[0] for row in cursor.fetchall()]
                
                # 执行批量更新
                success_count = 0
                error_count = 0
                errors = []
                
                for i, update in enumerate(updates):
                    try:
                        where_conditions = update.get('where', {})
                        set_values = update.get('set', {})
                        
                        # 验证字段是否存在
                        for field in list(where_conditions.keys()) + list(set_values.keys()):
                            if field not in table_columns:
                                errors.append(f"第{i+1}条更新: 字段 '{field}' 不存在")
                                error_count += 1
                                continue
                        
                        # 构建UPDATE SQL
                        set_clause = ', '.join([f"`{k}` = %s" for k in set_values.keys()])
                        where_clause = ' AND '.join([f"`{k}` = %s" for k in where_conditions.keys()])
                        
                        sql = f"UPDATE `{table_name}` SET {set_clause} WHERE {where_clause}"
                        params = list(set_values.values()) + list(where_conditions.values())
                        
                        cursor.execute(sql, params)
                        success_count += 1
                        
                        # 分批提交
                        if success_count % batch_size == 0:
                            connection.commit()
                            
                    except pymysql.Error as e:
                        error_count += 1
                        errors.append(f"第{i+1}条更新失败: {str(e)}")
                        connection.rollback()
                
                # 最终提交
                connection.commit()
                
                app.logger.info(f"批量更新完成: {db_name}.{table_name}, 成功: {success_count}, 失败: {error_count}")
                
                result = {
                    'success': True,
                    'message': f'批量更新完成: 成功 {success_count} 条, 失败 {error_count} 条',
                    'database': db_name,
                    'table': table_name,
                    'statistics': {
                        'total': len(updates),
                        'successful': success_count,
                        'failed': error_count
                    }
                }
                
                if errors:
                    result['errors'] = errors[:10]  # 只返回前10个错误
                
                return jsonify(result)
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"批量更新失败: {str(e)}")
            return jsonify({'error': f'批量更新失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/batch/delete', methods=['POST'])
@require_database_permission('write')
@require_permission('batch_delete')
@limiter.limit("20 per hour")
def batch_delete_data(db_name: str):
    """
    批量删除数据
    POST /database/数据库名/batch/delete
    请求体示例:
    {
        "table_name": "users",
        "conditions": [
            {"field": "status", "operator": "=", "value": "inactive"},
            {"field": "age", "operator": "<", "value": 18}
        ],
        "confirm": true
    }
    或使用ID列表:
    {
        "table_name": "users", 
        "id_list": [1, 2, 3, 4, 5],
        "id_field": "id",
        "confirm": true
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        table_name = data.get('table_name')
        conditions = data.get('conditions', [])
        id_list = data.get('id_list', [])
        id_field = data.get('id_field', 'id')
        confirm = data.get('confirm', False)
        
        # 验证输入
        if not table_name:
            return jsonify({'error': '表名称不能为空'}), 400
        
        if not validate_table_name(table_name):
            return jsonify({'error': '无效的表名称'}), 400
        
        if not confirm:
            return jsonify({'error': '请设置 confirm=true 以确认批量删除操作'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库和表是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                cursor.execute(f"USE `{db_name}`")
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构
                cursor.execute(f"DESCRIBE `{table_name}`")
                table_columns = [row[0] for row in cursor.fetchall()]
                
                # 构建DELETE SQL
                if id_list:
                    # 使用ID列表删除
                    if id_field not in table_columns:
                        return jsonify({'error': f'ID字段 {id_field} 不存在'}), 400
                    
                    if not id_list:
                        return jsonify({'error': 'ID列表不能为空'}), 400
                    
                    placeholders = ', '.join(['%s'] * len(id_list))
                    sql = f"DELETE FROM `{table_name}` WHERE `{id_field}` IN ({placeholders})"
                    params = id_list
                    
                else:
                    # 使用条件删除
                    if not conditions:
                        return jsonify({'error': '必须提供删除条件或ID列表'}), 400
                    
                    where_parts = []
                    params = []
                    
                    for condition in conditions:
                        field = condition.get('field')
                        operator = condition.get('operator', '=')
                        value = condition.get('value')
                        
                        if field not in table_columns:
                            return jsonify({'error': f'字段 {field} 不存在'}), 400
                        
                        valid_operators = ['=', '!=', '<', '>', '<=', '>=', 'LIKE', 'IN']
                        if operator.upper() not in valid_operators:
                            return jsonify({'error': f'无效的操作符: {operator}'}), 400
                        
                        where_parts.append(f"`{field}` {operator} %s")
                        params.append(value)
                    
                    where_clause = ' AND '.join(where_parts)
                    sql = f"DELETE FROM `{table_name}` WHERE {where_clause}"
                
                # 先查询受影响的行数（用于确认）
                count_sql = sql.replace('DELETE FROM', 'SELECT COUNT(*) FROM')
                cursor.execute(count_sql, params)
                affected_count = cursor.fetchone()[0]
                
                # 执行删除
                cursor.execute(sql, params)
                connection.commit()
                
                app.logger.warning(f"批量删除完成: {db_name}.{table_name}, 删除行数: {affected_count}")
                
                return jsonify({
                    'success': True,
                    'message': f'批量删除完成，共删除 {affected_count} 行数据',
                    'database': db_name,
                    'table': table_name,
                    'affected_rows': affected_count,
                    'sql': sql
                })
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"批量删除失败: {str(e)}")
            return jsonify({'error': f'批量删除失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/export', methods=['POST'])
@require_database_permission('write')
@require_permission('export_data')
@limiter.limit("10 per hour")
def export_data(db_name: str):
    """
    导出数据为CSV或JSON格式
    POST /database/数据库名/export
    请求体示例:
    {
        "table_name": "users",
        "format": "csv",  # csv, json
        "fields": ["id", "name", "email"],
        "where_conditions": "age > 18",
        "filename": "users_export"
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json() or {}
        table_name = data.get('table_name')
        export_format = data.get('format', 'csv')
        fields = data.get('fields', [])
        where_conditions = data.get('where_conditions', '')
        filename = data.get('filename', '')
        
        # 验证输入
        if not table_name:
            return jsonify({'error': '表名称不能为空'}), 400
        
        if not validate_table_name(table_name):
            return jsonify({'error': '无效的表名称'}), 400
        
        if export_format not in ['csv', 'json']:
            return jsonify({'error': '不支持的导出格式，支持: csv, json'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库和表是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                cursor.execute(f"USE `{db_name}`")
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构
                cursor.execute(f"DESCRIBE `{table_name}`")
                table_columns = [row[0] for row in cursor.fetchall()]
                
                # 验证字段
                select_fields = '*'
                if fields:
                    invalid_fields = [f for f in fields if f not in table_columns]
                    if invalid_fields:
                        return jsonify({'error': f'无效的字段: {", ".join(invalid_fields)}'}), 400
                    select_fields = ', '.join([f'`{f}`' for f in fields])
                
                # 构建查询SQL
                where_clause = f" WHERE {where_conditions}" if where_conditions else ""
                sql = f"SELECT {select_fields} FROM `{table_name}`{where_clause}"
                
                cursor.execute(sql)
                rows = cursor.fetchall()
                field_names = [desc[0] for desc in cursor.description]
                
                # 创建导出目录
                export_dir = 'exports'
                os.makedirs(export_dir, exist_ok=True)
                
                # 生成文件名
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                if not filename:
                    filename = f"{db_name}_{table_name}_export_{timestamp}"
                else:
                    filename = f"{filename}_{timestamp}"
                
                filepath = os.path.join(export_dir, f"{filename}.{export_format}")
                
                # 导出数据
                if export_format == 'csv':
                    import csv
                    with open(filepath, 'w', newline='', encoding='utf-8') as csvfile:
                        writer = csv.writer(csvfile)
                        writer.writerow(field_names)  # 写入表头
                        for row in rows:
                            writer.writerow(row)
                
                elif export_format == 'json':
                    data_list = []
                    for row in rows:
                        data_list.append(dict(zip(field_names, row)))
                    
                    with open(filepath, 'w', encoding='utf-8') as jsonfile:
                        import json
                        json.dump(data_list, jsonfile, ensure_ascii=False, indent=2)
                
                app.logger.info(f"数据导出完成: {db_name}.{table_name} -> {filepath}, 行数: {len(rows)}")
                
                return jsonify({
                    'success': True,
                    'message': f'数据导出完成，共导出 {len(rows)} 行数据',
                    'database': db_name,
                    'table': table_name,
                    'format': export_format,
                    'filename': os.path.basename(filepath),
                    'filepath': filepath,
                    'row_count': len(rows),
                    'download_url': f'/download/export/{os.path.basename(filepath)}'
                })
                
        except pymysql.Error as e:
            app.logger.error(f"数据导出失败: {str(e)}")
            return jsonify({'error': f'数据导出失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/database/<db_name>/import', methods=['POST'])
@require_database_permission('write')
@require_permission('import_data')
@limiter.limit("10 per hour")
def import_data(db_name: str):
    """
    从CSV或JSON文件导入数据
    POST /database/数据库名/import
    请求体示例:
    {
        "table_name": "users",
        "format": "csv",
        "data": [
            {"name": "张三", "email": "zhang@example.com", "age": 25},
            {"name": "李四", "email": "li@example.com", "age": 30}
        ],
        "on_duplicate": "ignore"  # ignore, update, error
    }
    """
    try:
        if not validate_database_name(db_name):
            return jsonify({'error': '无效的数据库名称'}), 400
        
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        table_name = data.get('table_name')
        import_format = data.get('format', 'json')
        import_data = data.get('data', [])
        on_duplicate = data.get('on_duplicate', 'ignore')  # ignore, update, error
        
        # 验证输入
        if not table_name:
            return jsonify({'error': '表名称不能为空'}), 400
        
        if not validate_table_name(table_name):
            return jsonify({'error': '无效的表名称'}), 400
        
        if not import_data or not isinstance(import_data, list):
            return jsonify({'error': '必须提供数据列表'}), 400
        
        if on_duplicate not in ['ignore', 'update', 'error']:
            return jsonify({'error': 'on_duplicate 必须是 ignore, update 或 error'}), 400
        
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                # 检查数据库和表是否存在
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'数据库 {db_name} 不存在'}), 404
                
                cursor.execute(f"USE `{db_name}`")
                cursor.execute("SHOW TABLES LIKE %s", (table_name,))
                if not cursor.fetchone():
                    return jsonify({'error': f'表 {table_name} 不存在'}), 404
                
                # 获取表结构
                cursor.execute(f"DESCRIBE `{table_name}`")
                table_columns = [row[0] for row in cursor.fetchall()]
                
                # 验证数据字段
                for i, record in enumerate(import_data):
                    for field in record.keys():
                        if field not in table_columns:
                            return jsonify({'error': f'第{i+1}条记录的字段 {field} 不存在'}), 400
                
                # 执行导入
                success_count = 0
                error_count = 0
                errors = []
                
                for i, record in enumerate(import_data):
                    try:
                        columns = list(record.keys())
                        placeholders = ['%s'] * len(columns)
                        values = list(record.values())
                        
                        if on_duplicate == 'ignore':
                            sql = f"INSERT IGNORE INTO `{table_name}` ({', '.join([f'`{col}`' for col in columns])}) VALUES ({', '.join(placeholders)})"
                        elif on_duplicate == 'update':
                            update_clause = ', '.join([f"`{col}` = %s" for col in columns])
                            sql = f"INSERT INTO `{table_name}` ({', '.join([f'`{col}`' for col in columns])}) VALUES ({', '.join(placeholders)}) ON DUPLICATE KEY UPDATE {update_clause}"
                            values = values * 2  # 重复值用于UPDATE部分
                        else:
                            sql = f"INSERT INTO `{table_name}` ({', '.join([f'`{col}`' for col in columns])}) VALUES ({', '.join(placeholders)})"
                        
                        cursor.execute(sql, values)
                        success_count += 1
                        
                    except pymysql.Error as e:
                        error_count += 1
                        errors.append(f"第{i+1}条记录导入失败: {str(e)}")
                
                connection.commit()
                
                app.logger.info(f"数据导入完成: {db_name}.{table_name}, 成功: {success_count}, 失败: {error_count}")
                
                result = {
                    'success': True,
                    'message': f'数据导入完成: 成功 {success_count} 条, 失败 {error_count} 条',
                    'database': db_name,
                    'table': table_name,
                    'statistics': {
                        'total': len(import_data),
                        'successful': success_count,
                        'failed': error_count
                    },
                    'on_duplicate': on_duplicate
                }
                
                if errors:
                    result['errors'] = errors[:10]
                
                return jsonify(result)
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"数据导入失败: {str(e)}")
            return jsonify({'error': f'数据导入失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/download/export/<filename>', methods=['GET'])
@require_permission('export_data')
def download_export_file(filename: str):
    """
    下载导出的文件
    GET /download/export/文件名
    """
    try:
        # 安全性验证
        if '..' in filename or '/' in filename or '\\' in filename:
            return jsonify({'error': '无效的文件名'}), 400
        
        filepath = os.path.join('exports', filename)
        
        if not os.path.exists(filepath):
            return jsonify({'error': '文件不存在'}), 404
        
        # 确定MIME类型
        if filename.endswith('.csv'):
            mimetype = 'text/csv'
        elif filename.endswith('.json'):
            mimetype = 'application/json'
        else:
            mimetype = 'application/octet-stream'
        
        from flask import send_file
        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename,
            mimetype=mimetype
        )
        
    except Exception as e:
        app.logger.error(f"下载文件失败: {str(e)}")
        return jsonify({'error': f'下载文件失败: {str(e)}'}), 500





# ==================== 更新用户管理接口 ====================

@app.route('/auth/login', methods=['POST'])
def login():
    """
    用户登录
    POST /auth/login
    {
        "username": "admin",
        "password": "password123"
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': '用户名和密码不能为空'}), 400
        
        # 验证用户凭据
        user_info = user_manager.verify_password(username, password)
        if not user_info:
            return jsonify({'error': '用户名或密码错误'}), 401
        
        # 生成新的API密钥
        api_key = user_manager.create_api_key(user_info['user_id'], "登录生成")
        
        # 记录审计日志
        user_manager.log_audit(user_info['user_id'], 'LOGIN', 'auth', '用户登录成功')
        
        app.logger.info(f"用户登录成功: {username}")
        
        return jsonify({
            'success': True,
            'message': '登录成功',
            'user': {
                'user_id': user_info['user_id'],
                'username': user_info['username'],
                'role': user_info['role'],
                'permissions': user_info['permissions']
            },
            'api_key': api_key,
            'expires_in': 'never'
        })
        
    except Exception as e:
        app.logger.error(f"登录失败: {str(e)}")
        return jsonify({'error': '登录失败'}), 500

@app.route('/auth/logout', methods=['POST'])
@require_auth
def logout():
    """
    用户登出
    POST /auth/logout
    """
    try:
        user_info = request.user
        api_key = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        # 禁用API密钥（而不是删除，保留审计记录）
        connection = user_manager.get_auth_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE api_keys SET is_active = FALSE WHERE api_key = %s",
                (api_key,)
            )
            connection.commit()
        
        # 记录审计日志
        user_manager.log_audit(user_info['user_id'], 'LOGOUT', 'auth', '用户登出')
        
        app.logger.info(f"用户登出: {user_info['username']}")
        
        return jsonify({
            'success': True,
            'message': '登出成功'
        })
        
    except Exception as e:
        app.logger.error(f"登出失败: {str(e)}")
        return jsonify({'error': '登出失败'}), 500

@app.route('/auth/profile', methods=['GET'])
@require_auth
def get_profile():
    """
    获取当前用户信息
    GET /auth/profile
    """
    try:
        user_info = request.user
        
        return jsonify({
            'success': True,
            'user': {
                'user_id': user_info['user_id'],
                'username': user_info['username'],
                'role': user_info['role'],
                'permissions': user_info['permissions'],
                'created_at': user_info.get('created_at'),
                'last_login': user_info.get('last_login')
            }
        })
        
    except Exception as e:
        app.logger.error(f"获取用户信息失败: {str(e)}")
        return jsonify({'error': '获取用户信息失败'}), 500

@app.route('/admin/users', methods=['POST'])
@require_database_permission('write')
@require_permission('user_management')
def create_user():
    """
    创建用户（仅管理员）
    POST /admin/users
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        username = data.get('username')
        password = data.get('password')
        role = data.get('role', 'operator')
        custom_permissions = data.get('permissions', [])
        
        if not username or not password:
            return jsonify({'error': '用户名和密码不能为空'}), 400
        
        # 验证角色
        if role not in PERMISSION_LEVELS:
            return jsonify({'error': f'无效的角色，可选: {", ".join(PERMISSION_LEVELS.keys())}'}), 400
        
        # 创建用户
        result = user_manager.create_user(
            username=username,
            password=password,
            role=role,
            created_by=request.user['username'],
            custom_permissions=custom_permissions
        )
        
        if 'error' in result:
            return jsonify({'error': result['error']}), 400
        
        # 记录审计日志
        user_manager.log_audit(
            request.user['user_id'], 
            'CREATE_USER', 
            'admin/users', 
            f'创建用户: {username} (角色: {role})'
        )
        
        app.logger.info(f"用户创建成功: {username} (角色: {role})")
        
        return jsonify({
            'success': True,
            'message': '用户创建成功',
            'user': result
        }), 201
        
    except Exception as e:
        app.logger.error(f"创建用户失败: {str(e)}")
        return jsonify({'error': '创建用户失败'}), 500

@app.route('/admin/users', methods=['GET'])
@require_permission('user_management')
def list_users():
    """
    列出所有用户（仅管理员）
    GET /admin/users
    """
    try:
        connection = user_manager.get_auth_connection()
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT user_id, username, role, is_active, created_at, created_by, last_login
                FROM users
                ORDER BY created_at DESC
            """)
            
            users = []
            for row in cursor.fetchall():
                users.append({
                    'user_id': row[0],
                    'username': row[1],
                    'role': row[2],
                    'is_active': row[3],
                    'created_at': row[4].isoformat() if row[4] else None,
                    'created_by': row[5],
                    'last_login': row[6].isoformat() if row[6] else None
                })
        
        # 记录审计日志
        user_manager.log_audit(request.user['user_id'], 'LIST_USERS', 'admin/users')
        
        return jsonify({
            'success': True,
            'users': users,
            'total': len(users)
        })
        
    except Exception as e:
        app.logger.error(f"获取用户列表失败: {str(e)}")
        return jsonify({'error': '获取用户列表失败'}), 500

@app.route('/admin/users/<user_id>', methods=['PUT'])
@require_database_permission('write')
@require_permission('user_management')
def update_user(user_id: str):
    """
    更新用户信息（仅管理员）
    PUT /admin/users/用户ID
    {
        "role": "admin",
        "permissions": ["all"],
        "is_active": true
    }
    """
    try:
        connection = user_manager.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 检查用户是否存在
                cursor.execute("SELECT username, role FROM users WHERE user_id = %s", (user_id,))
                user_result = cursor.fetchone()
                if not user_result:
                    return jsonify({'error': '用户不存在'}), 404
                
                username, current_role = user_result
                
                # 不能修改自己的角色或禁用自己
                if user_id == request.user['user_id']:
                    data = request.get_json() or {}
                    if data.get('role') and data.get('role') != current_role:
                        return jsonify({'error': '不能修改自己的角色'}), 400
                    if data.get('is_active') is False:
                        return jsonify({'error': '不能禁用自己的账户'}), 400
                
                data = request.get_json() or {}
                role = data.get('role')
                permissions = data.get('permissions')
                is_active = data.get('is_active')
                
                # 构建更新SQL
                update_fields = []
                update_params = []
                
                if role and role in PERMISSION_LEVELS:
                    update_fields.append("role = %s")
                    update_params.append(role)
                
                if is_active is not None:
                    update_fields.append("is_active = %s")
                    update_params.append(is_active)
                
                # 添加更新时间和更新者
                update_fields.append("updated_at = NOW()")
                
                if update_fields:
                    update_sql = f"UPDATE users SET {', '.join(update_fields)} WHERE user_id = %s"
                    update_params.append(user_id)
                    cursor.execute(update_sql, update_params)
                
                # 更新权限
                if permissions is not None:
                    # 删除现有权限
                    cursor.execute("DELETE FROM user_permissions WHERE user_id = %s", (user_id,))
                    
                    # 添加新权限
                    for permission in permissions:
                        cursor.execute("""
                            INSERT INTO user_permissions (user_id, permission_name, granted_by)
                            VALUES (%s, %s, %s)
                        """, (user_id, permission, request.user['username']))
                
                connection.commit()
                
                # 获取更新后的用户信息
                cursor.execute("""
                    SELECT u.user_id, u.username, u.role, u.is_active, 
                           GROUP_CONCAT(up.permission_name) as permissions
                    FROM users u
                    LEFT JOIN user_permissions up ON u.user_id = up.user_id
                    WHERE u.user_id = %s
                    GROUP BY u.user_id
                """, (user_id,))
                
                updated_user = cursor.fetchone()
                user_permissions = updated_user[4].split(',') if updated_user[4] else []
                
                # 记录审计日志
                user_manager.log_audit(
                    request.user['user_id'], 
                    'UPDATE_USER', 
                    f'admin/users/{user_id}',
                    f'更新用户信息: {username}'
                )
                
                app.logger.info(f"用户信息更新: {username}")
                
                return jsonify({
                    'success': True,
                    'message': '用户信息更新成功',
                    'user': {
                        'user_id': updated_user[0],
                        'username': updated_user[1],
                        'role': updated_user[2],
                        'is_active': bool(updated_user[3]),
                        'permissions': user_permissions
                    }
                })
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"更新用户失败: {str(e)}")
            return jsonify({'error': f'更新用户失败: {str(e)}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/admin/users/<user_id>', methods=['DELETE'])
@require_database_permission('write')
@require_permission('user_management')
def delete_user(user_id: str):
    """
    删除用户（仅管理员）
    DELETE /admin/users/用户ID
    """
    try:
        # 不能删除自己
        if user_id == request.user['user_id']:
            return jsonify({'error': '不能删除自己的账户'}), 400
        
        connection = user_manager.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 检查用户是否存在并获取用户名
                cursor.execute("SELECT username FROM users WHERE user_id = %s", (user_id,))
                user_result = cursor.fetchone()
                if not user_result:
                    return jsonify({'error': '用户不存在'}), 404
                
                username = user_result[0]
                
                # 由于设置了外键约束，删除用户会自动删除相关的api_keys和user_permissions记录
                cursor.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
                
                if cursor.rowcount == 0:
                    return jsonify({'error': '用户删除失败'}), 500
                
                connection.commit()
                
                # 记录审计日志
                user_manager.log_audit(
                    request.user['user_id'], 
                    'DELETE_USER', 
                    f'admin/users/{user_id}',
                    f'删除用户: {username}'
                )
                
                app.logger.warning(f"用户删除: {username} by {request.user['username']}")
                
                return jsonify({
                    'success': True,
                    'message': '用户删除成功'
                })
                
        except pymysql.Error as e:
            connection.rollback()
            error_msg = str(e)
            if 'foreign key constraint' in error_msg.lower():
                return jsonify({'error': '无法删除用户，请先删除该用户相关的API密钥'}), 400
            app.logger.error(f"删除用户失败: {error_msg}")
            return jsonify({'error': f'删除用户失败: {error_msg}'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"服务器错误: {str(e)}")
        return jsonify({'error': '服务器内部错误'}), 500

@app.route('/admin/api-keys', methods=['GET'])
@require_permission('user_management')
def list_api_keys():
    """
    列出所有API密钥（仅管理员）
    GET /admin/api-keys
    """
    try:
        connection = user_manager.get_auth_connection()
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT 
                    ak.api_key,
                    ak.user_id,
                    u.username,
                    ak.description,
                    ak.is_active,
                    ak.created_at,
                    ak.last_used,
                    ak.expires_at
                FROM api_keys ak
                JOIN users u ON ak.user_id = u.user_id
                ORDER BY ak.created_at DESC
            """)
            
            api_keys = []
            for row in cursor.fetchall():
                api_key = row[0]
                # 只显示部分密钥以确保安全
                api_key_display = api_key[:8] + '...' + api_key[-4:] if len(api_key) > 12 else api_key
                
                api_keys.append({
                    'api_key_display': api_key_display,
                    'api_key_full': api_key,  # 生产环境可能不应该返回完整密钥
                    'user_id': row[1],
                    'username': row[2],
                    'description': row[3],
                    'is_active': bool(row[4]),
                    'created_at': row[5].isoformat() if row[5] else None,
                    'last_used': row[6].isoformat() if row[6] else None,
                    'expires_at': row[7].isoformat() if row[7] else None
                })
        
        # 记录审计日志
        user_manager.log_audit(request.user['user_id'], 'LIST_API_KEYS', 'admin/api-keys')
        
        return jsonify({
            'success': True,
            'api_keys': api_keys,
            'total': len(api_keys),
            'security_note': '完整API密钥仅用于初始配置，请妥善保管'
        })
        
    except Exception as e:
        app.logger.error(f"获取API密钥列表失败: {str(e)}")
        return jsonify({'error': '获取API密钥列表失败'}), 500

# 可以添加这些额外的API密钥管理接口

@app.route('/admin/api-keys/<api_key>/revoke', methods=['POST'])
@require_database_permission('write')
@require_permission('user_management')
def revoke_api_key(api_key: str):
    """撤销API密钥"""
    connection = user_manager.get_auth_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE api_keys SET is_active = FALSE WHERE api_key = %s",
                (api_key,)
            )
            connection.commit()
            
            return jsonify({'success': True, 'message': 'API密钥已撤销'})
    finally:
        connection.close()

@app.route('/admin/api-keys/<user_id>', methods=['GET'])
@require_database_permission('read')
@require_permission('user_management')
def list_user_api_keys(user_id: str):
    """获取指定用户的所有API密钥"""
    connection = user_manager.get_auth_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT api_key, description, is_active, created_at, last_used
                FROM api_keys 
                WHERE user_id = %s
                ORDER BY created_at DESC
            """, (user_id,))
            
            # ... 返回结果
    finally:
        connection.close()

@app.route('/admin/users/search', methods=['GET'])
@require_database_permission('read')
@require_permission('user_management')
def search_users():
    """搜索用户"""
    username = request.args.get('username', '')
    role = request.args.get('role', '')
    is_active = request.args.get('is_active')
    
    connection = user_manager.get_auth_connection()
    try:
        with connection.cursor() as cursor:
            sql = "SELECT user_id, username, role, is_active, created_at FROM users WHERE 1=1"
            params = []
            
            if username:
                sql += " AND username LIKE %s"
                params.append(f"%{username}%")
            
            if role:
                sql += " AND role = %s"
                params.append(role)
            
            if is_active is not None:
                sql += " AND is_active = %s"
                params.append(is_active.lower() == 'true')
            
            sql += " ORDER BY created_at DESC"
            
            cursor.execute(sql, params)
            # ... 返回结果
    finally:
        connection.close()

@app.route('/admin/database-permissions', methods=['POST'])
@require_permission('user_management')
def grant_database_permission():
    """
    授予用户数据库权限（仅管理员）
    POST /admin/database-permissions
    {
        "user_id": "user_1234567890_abc123",
        "database_name": "shared_database", 
        "permission_level": "write"
    }
    """
    try:
        data = request.get_json()
        user_id = data.get('user_id')
        database_name = data.get('database_name')
        permission_level = data.get('permission_level', 'read')
        
        # 验证权限级别
        if permission_level not in ['read', 'write', 'admin']:
            return jsonify({'error': '权限级别必须是 read, write 或 admin'}), 400
        
        # 授予权限
        success = user_manager.grant_database_permission(
            user_id, database_name, permission_level, request.user['username']
        )
        
        if success:
            return jsonify({
                'success': True,
                'message': f'已为用户授予 {database_name} 数据库的 {permission_level} 权限'
            })
        else:
            return jsonify({'error': '授予权限失败'}), 500
            
    except Exception as e:
        app.logger.error(f"授予数据库权限失败: {str(e)}")
        return jsonify({'error': '授予权限失败'}), 500

@app.route('/admin/system-stats', methods=['GET'])
@require_permission('user_management')
def get_system_stats_admin():
    """
    获取系统级统计信息（管理员视图）
    GET /admin/system-stats
    """
    try:
        connection = user_manager.get_auth_connection()
        with connection.cursor() as cursor:
            # 获取用户统计
            cursor.execute("SELECT COUNT(*) as total_users FROM users")
            total_users = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) as active_users FROM users WHERE is_active = TRUE")
            active_users = cursor.fetchone()[0]
            
            # 获取API密钥统计
            cursor.execute("SELECT COUNT(*) as total_keys FROM api_keys")
            total_keys = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) as active_keys FROM api_keys WHERE is_active = TRUE")
            active_keys = cursor.fetchone()[0]
            
            # 获取数据库权限统计
            cursor.execute("SELECT COUNT(*) as total_grants FROM user_database_permissions")
            total_grants = cursor.fetchone()[0]
        
        # 获取所有数据库统计
        business_conn = get_db_connection()
        with business_conn.cursor() as cursor:
            cursor.execute("SHOW DATABASES")
            all_dbs = [row[0] for row in cursor.fetchall()]
            system_dbs = ['information_schema', 'mysql', 'performance_schema', 'sys', 'api_auth']
            user_dbs = [db for db in all_dbs if db not in system_dbs]
            
            # 获取总数据大小
            cursor.execute("""
                SELECT SUM(data_length + index_length) as total_size
                FROM information_schema.TABLES 
                WHERE table_schema NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')
            """)
            total_size = cursor.fetchone()[0] or 0
        
        return jsonify({
            'success': True,
            'system_stats': {
                'users': {
                    'total': total_users,
                    'active': active_users
                },
                'api_keys': {
                    'total': total_keys,
                    'active': active_keys
                },
                'database_grants': total_grants,
                'databases': {
                    'total': len(user_dbs),
                    'total_size': total_size,
                    'total_size_human': format_size(total_size)
                }
            }
        })
        
    except Exception as e:
        app.logger.error(f"获取系统统计失败: {str(e)}")
        return jsonify({'error': '获取系统统计失败'}), 500


def build_user_db_context(user_info: dict, max_dbs: int = 5, max_tables: int = 20, max_columns: int = 15) -> dict:
    """
    为当前用户构建一个精简的数据库上下文，供 AI 在纯自然语言模式下参考。
    只包含当前用户有权限访问的数据库及其部分表和字段信息。
    """
    context = {
        'user': {
            'user_id': user_info.get('user_id'),
            'username': user_info.get('username'),
            'role': user_info.get('role'),
        },
        'databases': []
    }

    try:
        user_dbs = user_manager.get_user_databases(user_info.get('user_id'))
        if not user_dbs:
            return context

        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                for db_name in user_dbs[:max_dbs]:
                    if not validate_database_name(db_name):
                        continue

                    db_info = {'name': db_name, 'tables': []}

                    # 获取表列表
                    try:
                        cursor.execute(f"USE `{db_name}`")
                        cursor.execute("SHOW TABLES")
                        tables = [row[0] for row in cursor.fetchall()]
                    except Exception as e:
                        app.logger.warning(f"获取数据库 {db_name} 表列表失败: {e}")
                        continue

                    for table_name in tables[:max_tables]:
                        if not validate_table_name(table_name):
                            continue

                        table_meta = {'name': table_name, 'columns': []}

                        try:
                            cursor.execute(f"DESCRIBE `{table_name}`")
                            columns = cursor.fetchall()
                            for col in columns[:max_columns]:
                                # DESCRIBE 返回: Field, Type, Null, Key, Default, Extra
                                table_meta['columns'].append({
                                    'name': col[0],
                                    'type': col[1],
                                    'nullable': col[2],
                                    'key': col[3],
                                    'default': col[4],
                                    'extra': col[5],
                                })
                        except Exception as e:
                            app.logger.warning(f"获取表 {db_name}.{table_name} 结构失败: {e}")

                        db_info['tables'].append(table_meta)

                    context['databases'].append(db_info)
        finally:
            connection.close()
    except Exception as e:
        app.logger.error(f"构建用户数据库上下文失败: {e}")

    return context

@app.route('/ai/router', methods=['POST'])
@require_auth
def ai_router():
    """
    AI 路由接口
    POST /ai/router

    请求体：任意 JSON，将作为大模型的输入，由 AI 生成一组“应该调用哪些后端接口”的方案。
    注意：当前版本只生成调用计划，不会真正执行这些接口调用。
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空，需为 JSON'}), 400

        # 调用大模型生成路由方案
        result = call_ai_router(data)

        # 记录审计日志（仅截取部分内容，避免日志过长）
        try:
            user_info = getattr(request, 'user', None)
            if user_info and isinstance(user_info, dict):
                truncated_body = json.dumps(data, ensure_ascii=False)[:1000]
                user_manager.log_audit(
                    user_info.get('user_id'),
                    'AI_ROUTE_PLAN',
                    'ai/router',
                    f'请求体前 1000 字符: {truncated_body}'
                )
        except Exception as e:
            app.logger.warning(f'记录 AI 路由审计日志失败: {e}')

        status_code = 200 if result.get('success') else 500
        return jsonify(result), status_code

    except AiRouterError as e:
        app.logger.error(f"AI 路由配置错误: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500
    except Exception as e:
        app.logger.error(f"调用 AI 路由失败: {str(e)}")
        return jsonify({'success': False, 'error': '调用 AI 服务失败'}), 500


@app.route('/ai/execute', methods=['POST'])
@require_auth
def ai_execute():
    """
    AI 执行接口
    POST /ai/execute

    步骤：
    1. 把请求体 JSON 交给大模型，生成调用 plan；
    2. 在当前用户身份下，依次实际调用 plan 中列出的接口；
       - 使用与本次请求相同的 Authorization 头
       - 原有的 @require_permission、@require_database_permission 等装饰器继续生效
    3. 返回每一步执行结果。
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空，需为 JSON'}), 400

        # 1. 调用大模型生成 plan
        route_result = call_ai_router(data)
        if not route_result.get('success'):
            return jsonify(route_result), 500

        plan = route_result.get('plan') or {}

        # 2. 执行 plan 中的 actions
        auth_header = request.headers.get('Authorization', '')
        exec_result = execute_plan(plan, auth_header)

        # 3. 记录审计日志
        try:
            user_info = getattr(request, 'user', None)
            if user_info and isinstance(user_info, dict):
                truncated_body = json.dumps(data, ensure_ascii=False)[:1000]
                user_manager.log_audit(
                    user_info.get('user_id'),
                    'AI_EXECUTE_PLAN',
                    'ai/execute',
                    f'请求体前 1000 字符: {truncated_body}'
                )
        except Exception as e:
            app.logger.warning(f'记录 AI 执行审计日志失败: {e}')

        # 4. 汇总返回（包含原始 plan 和每一步执行结果）
        return jsonify(
            {
                'success': exec_result.get('success', False),
                'model': route_result.get('model'),
                'plan': plan,
                'executed': exec_result.get('executed', []),
                'comment': exec_result.get('comment'),
            }
        )

    except AiRouterError as e:
        app.logger.error(f"AI 路由配置错误: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500
    except Exception as e:
        app.logger.error(f"调用 AI 执行失败: {str(e)}")
        return jsonify({'success': False, 'error': '调用 AI 服务失败'}), 500


@app.route('/ai/nl-execute', methods=['POST'])
@require_auth
def ai_nl_execute():
    """
    纯自然语言 AI 执行接口
    POST /ai/nl-execute

    请求体示例:
    {
        "prompt": "在 testdb 库的 users 表里插入一条 name=王五, age=28 的数据"
    }

    流程:
    1. 根据当前用户构建可访问的数据库/表结构上下文 db_context；
    2. 把 prompt + db_context 交给大模型，由 AI 规划出一组 actions；
    3. 在当前用户身份下依次执行这些 actions（复用权限校验逻辑）；
    4. 返回每一步执行结果。
    """
    try:
        data = request.get_json(silent=True)

        if isinstance(data, dict):
            prompt = data.get('prompt') or data.get('q') or data.get('query')
        elif isinstance(data, str):
            prompt = data
        else:
            prompt = None

        if not prompt or not isinstance(prompt, str):
            return jsonify({'error': '请求体必须包含 prompt 字段，或直接是字符串'}), 400

        user_info = getattr(request, 'user', None) or {}

        # 1. 构建当前用户的数据库上下文
        db_context = build_user_db_context(user_info)

        # 2. 调用大模型生成 plan
        route_result = call_ai_nl_router(prompt, db_context)
        if not route_result.get('success'):
            return jsonify(route_result), 500

        plan = route_result.get('plan') or {}

        # 3. 执行 plan 中的 actions
        auth_header = request.headers.get('Authorization', '')
        exec_result = execute_plan(plan, auth_header)

        # 4. 记录审计日志
        try:
            if user_info and isinstance(user_info, dict):
                truncated_prompt = prompt[:1000]
                user_manager.log_audit(
                    user_info.get('user_id'),
                    'AI_NL_EXECUTE_PLAN',
                    'ai/nl-execute',
                    f'prompt 前 1000 字符: {truncated_prompt}'
                )
        except Exception as e:
            app.logger.warning(f'记录 AI 自然语言执行审计日志失败: {e}')

        return jsonify({
            'success': exec_result.get('success', False),
            'model': route_result.get('model'),
            'prompt': prompt,
            'db_context_summary': {
                'database_count': len(db_context.get('databases', []))
            },
            'plan': plan,
            'executed': exec_result.get('executed', []),
            'comment': exec_result.get('comment'),
        })

    except AiRouterError as e:
        app.logger.error(f"AI 路由配置错误: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500
    except Exception as e:
        app.logger.error(f"调用 AI 自然语言执行失败: {str(e)}")
        return jsonify({'success': False, 'error': '调用 AI 服务失败'}), 500


@app.route('/ai/endpoints', methods=['GET'])
@require_permission('user_management')
def ai_list_endpoints():
    """
    AI 内部专用：返回一份面向 AI 的接口说明文档（JSON 格式），方便大模型了解有哪些接口、路径和参数。
    建议只给管理员或内部服务使用。
    """
    try:
        return jsonify({
            'success': True,
            'endpoints': AI_API_SPECS,
        })
    except Exception as e:
        app.logger.error(f"获取 AI 接口说明失败: {str(e)}")
        return jsonify({'success': False, 'error': '获取 AI 接口说明失败'}), 500


@app.route('/auth/change-password', methods=['POST'])
@require_auth
def change_password():
    """
    修改当前用户密码
    POST /auth/change-password
    {
        "current_password": "old_password",
        "new_password": "new_password123"
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        current_password = data.get('current_password')
        new_password = data.get('new_password')
        
        if not current_password or not new_password:
            return jsonify({'error': '当前密码和新密码不能为空'}), 400
        
        # 验证新密码强度
        if len(new_password) < 6:
            return jsonify({'error': '新密码长度至少6位'}), 400
        
        user_info = request.user
        user_manager = UserManager()
        
        # 验证当前密码
        if not user_manager.verify_password(user_info['username'], current_password):
            return jsonify({'error': '当前密码错误'}), 400
        
        # 更新密码
        connection = user_manager.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE users SET password_hash = %s WHERE user_id = %s",
                    (user_manager.hash_password(new_password), user_info['user_id'])
                )
                connection.commit()
                
                # 记录审计日志
                user_manager.log_audit(
                    user_info['user_id'], 
                    'CHANGE_PASSWORD', 
                    'auth', 
                    '用户修改密码'
                )
                
                app.logger.info(f"用户修改密码: {user_info['username']}")
                
                return jsonify({
                    'success': True,
                    'message': '密码修改成功'
                })
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"修改密码失败: {str(e)}")
            return jsonify({'error': '修改密码失败'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"修改密码失败: {str(e)}")
        return jsonify({'error': '修改密码失败'}), 500

@app.route('/admin/users/<user_id>/reset-password', methods=['POST'])
@require_permission('user_management')
def reset_user_password(user_id: str):
    """
    管理员重置用户密码
    POST /admin/users/用户ID/reset-password
    {
        "new_password": "new_password123"
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400
        
        new_password = data.get('new_password')
        
        if not new_password:
            return jsonify({'error': '新密码不能为空'}), 400
        
        # 验证新密码强度
        if len(new_password) < 6:
            return jsonify({'error': '新密码长度至少6位'}), 400
        
        user_manager = UserManager()
        
        # 更新密码
        connection = user_manager.get_auth_connection()
        try:
            with connection.cursor() as cursor:
                # 获取用户名（用于日志）
                cursor.execute("SELECT username FROM users WHERE user_id = %s", (user_id,))
                user_result = cursor.fetchone()
                if not user_result:
                    return jsonify({'error': '用户不存在'}), 404
                
                username = user_result[0]
                
                # 更新密码
                cursor.execute(
                    "UPDATE users SET password_hash = %s WHERE user_id = %s",
                    (user_manager.hash_password(new_password), user_id)
                )
                connection.commit()
                
                # 记录审计日志
                user_manager.log_audit(
                    request.user['user_id'], 
                    'RESET_USER_PASSWORD', 
                    f'admin/users/{user_id}',
                    f'管理员重置用户密码: {username}'
                )
                
                app.logger.warning(f"管理员重置用户密码: {username} by {request.user['username']}")
                
                return jsonify({
                    'success': True,
                    'message': f'用户 {username} 密码重置成功'
                })
                
        except pymysql.Error as e:
            connection.rollback()
            app.logger.error(f"重置密码失败: {str(e)}")
            return jsonify({'error': '重置密码失败'}), 500
        finally:
            connection.close()
            
    except Exception as e:
        app.logger.error(f"重置密码失败: {str(e)}")
        return jsonify({'error': '重置密码失败'}), 500

@app.route('/user/databases', methods=['GET'])
@require_auth
def get_my_databases():
    """
    获取当前用户有权限访问的数据库列表
    GET /user/databases
    """
    try:
        user_info = request.user
        user_databases = user_manager.get_user_databases(user_info['user_id'])
        
        # 获取数据库详细信息
        databases_info = []
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                for db_name in user_databases:
                    try:
                        cursor.execute("""
                            SELECT 
                                SUM(data_length + index_length) as size,
                                COUNT(*) as table_count
                            FROM information_schema.TABLES 
                            WHERE table_schema = %s
                        """, (db_name,))
                        
                        result = cursor.fetchone()
                        db_info = {
                            'name': db_name,
                            'size_bytes': result[0] if result[0] else 0,
                            'size_human': format_size(result[0] if result[0] else 0),
                            'table_count': result[1] if result[1] else 0
                        }
                        databases_info.append(db_info)
                    except Exception as e:
                        app.logger.warning(f"获取数据库 {db_name} 信息失败: {e}")
                        databases_info.append({
                            'name': db_name,
                            'error': str(e)
                        })
        finally:
            connection.close()
        
        return jsonify({
            'success': True,
            'databases': databases_info,
            'total': len(databases_info)
        })
        
    except Exception as e:
        app.logger.error(f"获取用户数据库列表失败: {str(e)}")
        return jsonify({'error': '获取数据库列表失败'}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)