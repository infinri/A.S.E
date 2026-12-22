FROM mysql:8.4.10 AS mysql_distribution

FROM mariadb:11.8.9 AS mariadb
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

FROM mariadb AS mysql
COPY --from=mysql_distribution /usr/sbin/mysqld /usr/sbin/mysqld
COPY --from=mysql_distribution /usr/bin/mysql /usr/bin/mysql
COPY --from=mysql_distribution /usr/lib64/mysql /usr/lib64/mysql
COPY --from=mysql_distribution /usr/share/mysql-8.4 /usr/share/mysql-8.4
COPY --from=mysql_distribution /usr/lib64/libaio.so.1.0.1 /usr/lib64/mysql/private/libaio.so.1
ENV LD_LIBRARY_PATH=/usr/lib64/mysql/private

FROM postgres:18.1 AS postgresql
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

FROM mcr.microsoft.com/playwright/python:v1.51.0-noble AS browser
RUN /usr/bin/python3 -m pip install --break-system-packages --no-cache-dir playwright==1.51.0
