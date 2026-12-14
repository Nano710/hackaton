"""Les raccourcis de performance produisent exactement les memes octets que hklib (a lancer dans l'image)."""
import json, random, sys
sys.path.insert(0, '/srv')
from app import hklib, privacy, validation

rnd = random.Random(7)
alphabet = 'aé€\u2028"\\/\n\t<>&ü😀x0'
for _ in range(2000):
    e = {k: ''.join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12))) for k in ('a', 'Z', 'é', 'free_text')}
    e['status'] = rnd.randint(0, 599)
    assert validation.CANONICAL(e).encode('utf-8') == hklib.canonical_json(e)
    assert privacy.PRIVATE_JSON(e).encode() == json.dumps(e, ensure_ascii=False).encode()
    secret, value = e['a'] + 'k', e['Z']
    assert privacy.pseudonymizer(secret)(value) == hklib.pseudonym(secret, value)
print('OK equivalence octet pour octet sur 2000 cas')
