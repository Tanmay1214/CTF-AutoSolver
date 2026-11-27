import ctf

rows = ctf.challenges()
print(f"{'pos':>4} {'id':>4}  {'category':<10} {'pts':>5}  name")
for r in sorted(rows, key=lambda x: x.get("position") or 0):
    print(f"{str(r.get('position')):>4} {r['id']:>4}  {r.get('category',''):<10} "
          f"{r.get('value',0):>5}  {r['name']}")
print("total", len(rows))
