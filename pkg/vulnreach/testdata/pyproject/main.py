import yaml


def load_config(text):
    # Loads untrusted text with a loader that constructs arbitrary Python objects.
    return yaml.load(text, Loader=yaml.UnsafeLoader)


def render(data):
    return str(data)


if __name__ == "__main__":
    print(render(load_config(open("config.yml").read())))
