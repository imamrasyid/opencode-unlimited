"""Embedded trust roots for Switchback update manifests.

Only the public halves live here. The matching RSA-4096 private keys stay
offline under the maintainer's signing directory and must never be committed,
copied into release artifacts, or exposed to CI.
"""

from __future__ import annotations

CURRENT_SIGNING_KEY_ID = "sb-2026a"

UPDATE_PUBLIC_KEYS: dict[str, str] = {
    "sb-2026a": """-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAqsp/aWppvm6eALlJFVSZ
NKHaA3aPWesXRvAeMvWFLGoLyNRCIFrdY4SctSf4nCND0esRBxcbfr0t/NLhJnfN
GmLysVAxCPgn3NuZc1G6UUpINgSJRIqfBG3Z3e/za8S7ZCa7YWVTbg8C+k+/I/rH
ba9dpspuodRe/ztu9Fikuze1ISwFZW6ZVY0E+hnSFRieuqnnW1LxGtCvahZFhfid
HwZHLaS2O2affyCV3LEVzJGMrEbgplBtBG4W3b+szon2SMmLQxmTs2dpgFuV5MwD
Vz0zWxVxsHLdvTM0pglHyTh+PoU9/38aqi/dQ58pAR34foA7L2uWhka+80QIPzO7
C8Dg5OPJciA2REX+MmahqvTb506DsMTkIFbpGd647j2WHbcjWY47iEV5oh+1oGw+
PRt+F7kfhbgmqQRBlstdmArOt9ePx33rkB07j6k+xyeSZub2vv08txJpoJN0CLBG
1faEzcatPsI4mlcZPU233s22kqLqvrjRMr39il7oN48CDGbtWQXBp8qgk4lEC7Np
V3mbkFuaf4NkzJclqxBYFm2XOZN2WTg+77xZB5oDMQFlvsdGxi2d7QT5oGV4qg9Y
U2etfETitnleNUk84C9uwrpO1FoGXFV7ljP7sAwb70X12GUvA3fn9Tr3ROuqWGwW
w9Umb1Ue4hXFZlyGurr/jncCAwEAAQ==
-----END PUBLIC KEY-----
""",
    "sb-2026b": """-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAthEW23K4un+2ZfyxNSML
AMkr8ayjLWKh5L9PRzNnmKopnlS3i37oukxBvdxs1bOM7CsNhU4+r4jF/Sfjzo8+
x3j8pbzKix6UacEigYjJ2dlbk8XqgRcj8TAj3MIuxkXgdXc3xb3MARaiU8zrnZ0r
PHdj7trFpfnuazLZI1oWGjbST647gV63AKgOk1Q8lC0of1YFaGNB32dDSN1/34Zl
zaA1N6S+ILYa9otxPC8TWrjDZlXsK8kgF30O/yWlwQfY+seqUqeRpINDHz5xo0+O
n/zHngsIvQZXDTZaBrX+8QNrhx213eROiXuTAUYlBaet7WZKgp30yCsqI43PC4pM
H8iEYfgM3oJAQfy92hvWQj6Z7DYp0SaLaHKbVdc5TWoJfSRkeaiSBOuxOhET7uV9
PxO9sRUMSVEsep35sDAmiTLt8rYjuTu3QIC7u8kczFlat0Y4D31uP4k8FWmY4OhS
GShgn5ubJaziXvozoMttus/sLOMUlnjzVhhfKCXIIG++MDGuasUqzDvAw0LaFWZm
zOP5DI0Nao5a6Z2BMGYqyCi7tKpj/aL9Tx0/bJ+Ai9B7ODrq6Eyqogc3zR2fi/+y
dFp8ZVPr1m7LTYlMHZb5PCiRYw9gYa/xcf4uo9ExFpSITzUYG0hUiFsZ3sn7Xknj
FpeftT9QLqXJCtbsCakZY80CAwEAAQ==
-----END PUBLIC KEY-----
""",
}
