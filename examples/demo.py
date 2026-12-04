import os
from cryptography.fernet import Fernet
from vault import Vault
os.environ["VALO_VAULT_MASTER_KEY"]=Fernet.generate_key().decode()
v=Vault()
v.put("example","sample",{"value":42})
assert v.get("example","sample")=={"value":42}
print("PASS: synthetic encrypted roundtrip")
