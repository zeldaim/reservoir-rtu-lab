# 대시보드 캡처 전용 (문서 3.52) - 한 번 만들어 두고, 매일은 네트워크 없이(--network none) 로컬 index.html 만 찍는다.
#   docker build -t rtu-shot:1.49.1 reports/shot
FROM mcr.microsoft.com/playwright/python@sha256:42e251ec3238672c931be6c3565ff279690ae072c3e22058128d0412494f6866
RUN pip install --no-cache-dir playwright==1.49.1
COPY shot.py /shot.py
ENTRYPOINT ["python", "/shot.py"]
