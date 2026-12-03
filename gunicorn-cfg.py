bind = "0.0.0.0:5006"
workers = 2
worker_class = "gthread"
threads = 4
accesslog = "-"
errorlog = "-"
loglevel = "info"
capture_output = True
enable_stdio_inheritance = True
timeout = 120
# Recycle workers so slow leaks cannot accumulate. Jitter staggers the restarts.
max_requests = 2000
max_requests_jitter = 200
