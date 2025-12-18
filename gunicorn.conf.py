# gunicorn.conf.py
bind = "0.0.0.0:5000"
workers = 4
worker_class = "sync"
threads = 4
timeout = 120
max_requests = 1000
max_requests_jitter = 100