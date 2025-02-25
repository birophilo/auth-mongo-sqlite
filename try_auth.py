import argparse

import requests


BASE_URL = "http://localhost:8000"

signup_url = f"{BASE_URL}/signup"
login_url = f"{BASE_URL}/login"

example_signup_details = {
    "username": "myusername",
    "password": "mybloodypassword",
    "email": "me@myemail.com"
}

example_login_details = {
    "username": "myusername",
    "password": "mybloodypassword",
}


def signup(details):
    resp = requests.post(signup_url, json=details)
    print(resp.json())


def login(details):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    resp = requests.post(login_url, data=details, headers=headers)
    print(resp.json())


if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("-a", "--action")
    parser.add_argument("-u", "--username")
    parser.add_argument("-p", "--password")
    parser.add_argument("-e", "--email")

    args = parser.parse_args()
    action = args.action
    username = args.username
    email = args.email
    password = args.password

    if action == "signup":
        details = {"username": username, "email": email, "password": password}
        signup(details)
    elif action == "login":
        details = {"username": username, "email": email, "password": password}
        login(details)
