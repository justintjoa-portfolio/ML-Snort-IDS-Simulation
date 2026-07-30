FROM python:3.12-alpine
RUN apk add --no-cache iproute2 curl
WORKDIR /lab
COPY requirements.txt traffic.py evaluate.py ./
RUN pip install --no-cache-dir -r requirements.txt
