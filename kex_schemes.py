"""
3 key-exchange scheme behind one interface 

every sheme is 1 round trip protocol: 
        client_keygen()  -> (client_state, client_msg) 
        server_respond(client_msg)  -> (server_msg, server_secret) 
        client_finish(state, server_msg) -> client_secret 
classical : X25519 (ECDH) 
pq : ML-KEM-768 
hybrit : X25519ML-KEM-768 
        client_msg = mlkem_ek || x25519_pub 
        server_msg = mlkem_ct || x25519_pub 
        secret     = mlkem_ss || x25519_sss 

the raw secret is turned into a session key with HKDF-SHA256 (derive_key)
"""

import oqs 
from cryptography.hazmat.primitives import hashes, serialization 

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, 
    X25519PublicKey)

from cryptography.hazmat.primitives.kdf.hkdf import HKDF 

_RAW = dict(encoding=serialization.Encoding.Raw, 
            format=serialization.PublicFormat.Raw) 


def derive_key(secret: bytes, client_msg:bytes, server_msg:bytes) -> bytes:
    """HKDF-SHA256; tje transcripy is bound in through the info field"""

    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, 
        info=b"kex-demo|" + client_msg + server_msg).derive(secret) 



class X25519: 
    name = "classical" 
    label = "X25519"
    PK = 32 

    def client_keygen(self): 
        sk = X25519PrivateKey.generate() 
        return sk , sk.public_key().public_bytes(**_RAW)

    def server_respond(self, client_msg): 
        sk = X25519PrivateKey.generate() 
        ss = sk.exchange(X25519PublicKey.from_public_bytes(client_msg)) 
        return sk.public_key().public_bytes(**_RAW), ss 

    def client_finish(self, state, server_msg): 
        return state.exchange(X25519PublicKey.from_public_bytes(server_msg))



class MLKEM: 
    name = "pq"

    def __init__(self, alg="ML-KEM-768"): 
        self.alg = alg 
        self.label = alg 

    def client_keygen(self): 
        kem = oqs.KeyEncapsulation(self.alg) 
        ek = kem.generate_keypair() 
        return kem , bytes(ek) 

    def server_respond(self, client_msg): 
        with oqs.KeyEncapsulation(self.alg) as kem: 
            ct, ss = kem.encap_secret(client_msg) 
        return bytes(ct) , bytes(ss) 

    def client_finish(self, state, server_msg): 
        ss = state.decap_secret(server_msg) 
        state.free() 
        return bytes(ss) 


class Hybrid: 
    name = "hybrid" 

    def __init__(self, alg="ML-KEM-768"): 
        self.pq, self.cl = MLKEM(alg), X25519() 
        self.label = f"X25519+{alg}"
        with oqs.KeyEncapsulation(alg) as k: 
            self.EK = k.details["length_public_key"]
            self.CT = k.details["length_ciphertext"] 

    def client_keygen(self): 
        s_pq, m_pq = self.pq.client_keygen() 
        s_cl, m_cl = self.cl.client_keygen() 
        return (s_pq, s_cl), m_pq + m_cl

    def server_respond(self, client_msg): 
        m_pq, m_cl = client_msg[:self.EK], client_msg[self.EK:] 
        r_pq, ss_pq = self.pq.server_respond(m_pq) 
        r_cl, ss_cl = self.cl.server_respond(m_cl) 
        return r_pq + r_cl, ss_pq + ss_cl 

    def client_finish(self, state, server_msg): 
        s_pq, s_cl = state 
        ss_pq = self.pq.client_finish(s_pq, server_msg[:self.CT])
        ss_cl = self.cl.client_finish(s_cl, server_msg=[self.CT:]) 
        return ss_pq + ss_cl 


def main_schemes(): 
    """ the 3 shemes compared in the main experiment. """
    
    return [X25519(), MLKEM("ML-KEM-768"), Hybrid("ML-KEM-768")]
        


