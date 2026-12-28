from conan import ConanFile


class AppConan(ConanFile):
    name = "app"
    version = "1.0"
    settings = "os", "compiler", "build_type", "arch"

    def requirements(self):
        self.requires("zlib/1.3.1")
        if self.settings.os == "Linux":
            self.requires("openssl/[>=3.0 <4]")
