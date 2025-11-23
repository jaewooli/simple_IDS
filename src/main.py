from flask import Flask, request, Response
from dotenv import dotenv_values
import requests
import logging

app = Flask(__name__, static_folder=None)

config = dotenv_values(".env")

REAL_SERVER_URL = config["PROTOCOL"]+"://" + config["URL"] + ":" + config["PORT"]

MALICIOUS_PATTERNS = [
    "@\\",
    "@.",
    "@~"
]

# 로깅 설정
logging.basicConfig(filename='ids_log.txt', level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

def detect_attack(data):
    """요청 데이터에서 악성 패턴을 검사합니다."""
    # 데이터를 문자열로 변환하여 검사
    data_str = str(data).lower()
    
    for pattern in MALICIOUS_PATTERNS:
        if pattern in data_str:
            return True, pattern
    return False, None

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def proxy(path):
    # 1. 요청 정보 수집
    client_ip = request.remote_addr
    method = request.method
    headers = dict(request.headers)
    args = request.args.to_dict()
    form = request.form.to_dict()
    body = request.get_data(as_text=True)

    print(f"[*] Inspecting request from {client_ip}: {method} /{path}")

    # 2. 침입 탐지 로직 (Header, Args, Body 검사)
    is_attack, pattern = detect_attack([args, form, body, headers])

    if is_attack:
        log_msg = f"[ALERT] Attack Detected! IP: {client_ip}, Pattern: {pattern}, Path: /{path}"
        print(log_msg)
        logging.warning(log_msg)
        # 차단 (403 Forbidden)
        return Response("Access Denied by Simple IDS", status=403)

    # 3. 정상 요청일 경우 실제 서버로 포워딩
    try:
        print(REAL_SERVER_URL)
        # 실제 서버로 요청 전달
        resp = requests.request(
            method=method,
            url=f"{REAL_SERVER_URL}/{path}",
            headers={key: value for (key, value) in request.headers if key != 'Host'},
            data=request.get_data(),
            cookies=request.cookies,
            allow_redirects=False
        )
        print(resp)
        # 실제 서버의 응답을 클라이언트에게 반환
        excluded_headers = ['content-encoding', 'content-length', 'transfer-encoding', 'connection']
        headers = [(name, value) for (name, value) in resp.raw.headers.items()
                   if name.lower() not in excluded_headers]

        return Response(resp.content, resp.status_code, headers)

    except requests.exceptions.ConnectionError:
        return Response("Real Server is down", status=502)

if __name__ == '__main__':
    print(f"[*] IDS started on port 8081... Protecting {REAL_SERVER_URL}")
    app.run(host='127.0.0.1', port=8081, debug=True)