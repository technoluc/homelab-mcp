import sys,json
from core import status,decide
if len(sys.argv)!=2: raise SystemExit('Usage: python approve.py ACTION_ID')
print(json.dumps(status(sys.argv[1]),indent=2))
choice=input('Type APPROVE or REJECT: ')
if choice not in ('APPROVE','REJECT'): raise SystemExit('No change')
print(json.dumps(decide(sys.argv[1],choice=='APPROVE'),indent=2))
