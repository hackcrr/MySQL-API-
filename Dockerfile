# 使用Python官方镜像
FROM python:3.11-slim

# 设置工作目录
WORKDIR /app

# 复制依赖文件（利用Docker缓存层）
COPY requirements.txt .

# 安装Python依赖
RUN pip install --no-cache-dir -r requirements.txt

# 复制整个应用代码（包含 app.py、ai_router.py、ai_schema.py 等）
COPY . .

# 创建必要的目录
RUN mkdir -p logs backups exports

# 设置环境变量（可被运行时覆盖）
ENV DB_HOST=localhost
ENV DB_USER=root
ENV DB_PASSWORD=""
# 智谱大模型 API 密钥，部署时通过环境变量注入
ENV ZHIPU_API_KEY=""

# 暴露端口
EXPOSE 5000

# 设置启动命令
CMD ["python", "app.py"]