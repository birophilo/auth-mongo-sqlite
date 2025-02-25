

```bash
# start FastAPI auth service (SQLite database)
$ uvicorn --host 127.0.0.01 --port 8000 jwt_auth_sqlite:app

# or with Mongo database
$ uvicorn --host 127.0.0.01 --port 8000 jwt_auth_mongo:app

# signup
$ python try_auth.py -a signup -u harveysmith -p harveyspassword -e harvey@harvey.com

#login
$ python try_auth.py -a login -u harveysmith -p harveyspassword
```