"""Local design directions and structural review for the host."""
import re
from .arena import need,save,doc
from . import designkit,graph,engineering

choices={'shop':'store','marketplace':'store','booking':'booking','content':'journal','web':'journal','admin':'ops','saas':'ops'}
directions={
'store':('Make product choice and the final payable total visible together.', 'Show fees before confirmation and preserve choices after a failed payment.'),
'booking':('Put availability before contact details.', 'Keep timezone visible and offer adjacent times when a slot expires.'),
'ops':('Lead with actionable rows, filters and a persistent detail area.', 'Restore filters and keyboard focus after an action. Verify permissions and partial failures.'),
'journal':('Lead with one story, a clear byline and a readable measure.', 'Preserve reading position across font changes. Use a contents list for long pieces.')}
def design(profile,out,accent=None,task=None):
    need(profile in engineering.PROFILES,'Unknown profile')
    mode=task or choices.get(profile)
    need(mode in directions,'Specify --task for this profile if it has a web surface')
    if accent is not None:
        need(re.fullmatch('#[0-9a-fA-F]{6}',accent),'Use #RRGGBB')
    result=designkit.export(mode,out)
    tokens=doc(out/'tokens.json')
    if accent is not None:
        fg=max(['#ffffff','#000000'],key=lambda c:designkit.ratio(c,accent))
        tokens.update(action=accent,**{'on-action':fg})
        result['contrast'][1]=designkit.ratio(accent,fg)
        (out/'tokens.json').unlink()
        save(out/'tokens.json',tokens)
        with (out/'theme.css').open('a',encoding='utf8') as f:
            f.write(':root{--action:'+accent+';--on-action:'+fg+'}button{border:2px solid var(--ink)}')
    plan=dict(profile=profile,task=mode,reason=directions[mode][0],recovery=directions[mode][1],
              product=engineering.PROFILES[profile][1],contrast=result['contrast'],motion='Animate feedback after input. Keep reduced motion immediate.',
              acceptance=['Validate empty, loading, denied, offline and success states.','Check real content in both directions.','Record keyboard, pointer and screen reader evidence.'])
    save(out/'direction.json',plan)
    return dict(**result,direction=plan)

def components(nodes):
    # Two iterative passes keep long dependency chains off the Python stack.
    seen=set()
    order=[]
    for start in nodes:
        stack=[(start,False)]
        while stack:
            v,done=stack.pop()
            if done:
                order.append(v)
            elif v not in seen:
                seen.add(v)
                stack.append((v,True))
                stack.extend((u,False) for u in nodes[v]['imports'])
    seen.clear()
    for start in reversed(order):
        if start in seen: continue
        part=[]
        stack=[start]
        while stack:
            v=stack.pop()
            if v not in seen:
                seen.add(v)
                part.append(v)
                stack.extend(nodes[v]['used_by'])
        if len(part)>1: yield sorted(part)

def architecture(project,threshold=8):
    need(threshold>0,'Expected a positive dependency count')
    g=graph.graph(project)
    return analyze(g,threshold)

def analyze(g,threshold=8):
    nodes=g['nodes']
    cycles=list(components(nodes))
    hubs=sorted([dict(path=p,dependents=len(n['used_by']),imports=len(n['imports'])) for p,n in nodes.items()
                 if max(len(n['imports']),len(n['used_by']))>=threshold],key=lambda x:-max(x['imports'],x['dependents']))
    actions=[]
    if cycles:actions.append('Inspect each cyclic group for shared contracts. Test import order before moving code.')
    if hubs:actions.append('Run workspace impact on high fan-in files. Check whether high fan-out files combine separate responsibilities.')
    if not nodes or g['skipped'] or g['warnings']:actions.append('Check incomplete coverage, inventory warnings and unsupported files manually.')
    return dict(status='REVIEW' if actions else 'NO_FLAGS',snapshot=g['snapshot'],indexed=len(nodes),threshold=threshold,cycles=cycles,hubs=hubs,
                actions=actions,skipped=g['skipped'],excluded=g['excluded'],warnings=g['warnings'],
                capacity='Use tools capacity with measured throughput and service ceilings. Imports alone cannot establish scalability.')
