from pathlib import Path
import subprocess,re

def require(ok, why):
    if not ok: raise RuntimeError(why)
root=Path('upstream')
changes=subprocess.check_output(['git','diff','--cached','--name-only'],cwd=root,text=True).splitlines()
require(len(changes)==25 and sum(p.endswith('.swift') for p in changes)==17, 'unexpected scope')
require(all(p=='deps/build_ish.sh' or (p.startswith('src/ios/') and p.endswith('.swift')) or p.startswith('src/ios/default_mount/usr/local/bin/minis-') for p in changes), 'unexpected path')
subprocess.run(['git','diff','--cached','--check'],check=True,cwd=root)
store=(root/'src/ios/Providers/ProviderConfigStore.swift').read_text()
begin=store.index('enum ProviderCredentialSaveResult:')
end=store.index('// END CREDENTIAL SAVE POLICY',begin)
policy=store[begin:store.index('private struct ProviderCredentialKeychainAdapter:',begin)]
require('SecItemDelete(' not in policy and 'adapter.update(' in policy,'write contract')
Path('Policy.swift').write_text('import Foundation\n'+policy)
Path('SecurityAdapter.swift').write_text('import Foundation\nimport Security\n'+store[begin:end])
found=0
for src in (root/'src/ios').rglob('*.swift'):
    if 'MinisTests' in src.parts: continue
    for line in src.read_text().splitlines():
        if 'ProviderKeychainHelper.saveAPIKey(' not in line or line.strip().startswith('//'): continue
        require(re.match(r'\s*(?:guard |switch |let \w+ = )ProviderKeychainHelper\.saveAPIKey\(',line), 'unchecked API key write in '+src.name)
        found+=1
require(found==12, 'unexpected number of API key writes')
print('Verified',len(changes),'patched paths and',found,'direct API key write sites')
