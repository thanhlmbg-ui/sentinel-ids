# syntax=docker/dockerfile:1
# Image production cho Linux x86_64. Build từ gói do scripts/make_bundle.py tạo, không build từ thư mục dự án gốc.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM eclipse-temurin:8-jdk-noble@sha256:91e7c8037c34c18acf7767e27bb936c803be3f42920a3627bcfb3e4c2782a6dc AS flow
WORKDIR /src
COPY poc/extractor/src src
COPY poc/extractor/upstream_a26aae2 upstream_a26aae2
COPY poc/tools/commons-math3-3.5.jar .
RUN mkdir -p out/classes && find src upstream_a26aae2 -name '*.java' | LC_ALL=C sort > out/sources.txt \
 && javac -nowarn -encoding UTF-8 -source 1.8 -target 1.8 -cp commons-math3-3.5.jar -d out/classes @out/sources.txt && jar cf out/flow-extractor.jar -C out/classes .

FROM eclipse-temurin:8-jre-noble@sha256:38b3e9d4502b41b7121d487d21d9ecaec97a785f3db956d5016234f621e9b72a AS jre

FROM python:3.14.6-slim-trixie@sha256:7bec7ddcddeff7975d6ba9b4be7dd6f6b2f55e7491539145e2978f7f97ce9144 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8 LANG=C.UTF-8 IDS_JAVA=/opt/java/openjdk/bin/java PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin sentinel
WORKDIR /app/backend
COPY backend/requirements-prod.txt .
# Website không dùng ImageMath. Xóa hẳn module có lỗ hổng CVE-2026-137940 vì Pillow chưa có bản vá.
RUN pip install -r requirements-prod.txt && P=$(python -c "import PIL,os;print(os.path.dirname(PIL.__file__))") && rm -f "$P"/_imagingmath*.so "$P"/ImageMath.py && python -c "import reportlab.platypus, reportlab.graphics.shapes"
COPY --from=jre /opt/java/openjdk /opt/java/openjdk
COPY backend/alembic.ini ./
COPY backend/migrations migrations
COPY backend/app app
COPY poc/config /app/poc/config
COPY poc/services /app/poc/services
COPY poc/reports /app/poc/reports
COPY poc/tools /app/poc/tools
COPY Model /app/Model
COPY demo /app/demo
COPY deploy/entrypoint.sh deploy/java-sandbox deploy/sentinel /app/deploy/
COPY --from=flow /src/out/flow-extractor.jar /app/poc/extractor/build/flow-extractor.jar
COPY --from=web /src/dist /app/frontend/dist
RUN chmod 755 /app/deploy/* && ln -s /app/deploy/sentinel /usr/local/bin/sentinel && python -m compileall -q /app/backend/app /app/poc/services && mkdir /data && chown sentinel:sentinel /data

# Kiểm thử trên chính Linux này. Không đạt thì không có image.
FROM base AS test
COPY backend/requirements.txt ./
COPY backend/tests tests
COPY poc/tests /app/poc/tests
COPY poc/run_analysis.py /app/poc/
RUN grep -E '^(pytest|iniconfig|pluggy|pygments|httpx|httpcore|certifi)==' requirements.txt > /tmp/t.txt && pip install -r /tmp/t.txt
USER sentinel
ENV HOME=/tmp
RUN python -m pytest -q -p no:cacheprovider -W ignore tests/test_security.py tests/test_cloud.py && python -m pytest -q -p no:cacheprovider -W ignore tests/test_platform.py \
 && cd /app/poc && python -m pytest -q -p no:cacheprovider -W ignore tests/test_extractor.py tests/test_errors.py && touch /tmp/passed

FROM base
COPY --from=test /tmp/passed /app/deploy/tests-passed
EXPOSE 8000
# Bắt đầu bằng root chỉ để đổi chủ thư mục volume; entrypoint bỏ quyền root trước khi chạy bất kỳ mã nào của ứng dụng.
ENTRYPOINT ["/app/deploy/entrypoint.sh"]
