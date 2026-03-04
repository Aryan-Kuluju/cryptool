import hashlib

class HashModule:

    def sha256(self, message):
        return hashlib.sha256(message.encode()).hexdigest()

    def sha512(self, message):
        return hashlib.sha512(message.encode()).hexdigest()
