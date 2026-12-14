import sys

import requests
import yaml


def load_config(path):
    with open(path) as f:
        return yaml.load(f, Loader=yaml.FullLoader)


def fetch(url, proxy):
    return requests.get(url, proxies={"https": proxy}, timeout=10)


if __name__ == "__main__":
    cfg = load_config(sys.argv[1])
    print(fetch(cfg["url"], cfg["proxy"]).status_code)
