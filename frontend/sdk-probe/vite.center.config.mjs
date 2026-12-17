import base from './vite.config.mjs';
import {writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('./native-center/',import.meta.url));
export default {...base,root,plugins:[{name:'center-provenance',enforce:'pre',generateBundle:{order:'pre',handler(_opts,bundle){
const modules=Object.values(bundle).filter(x=>x.type==='chunk').flatMap(x=>Object.entries(x.modules).filter(([,m])=>m.renderedLength>0).map(([id])=>id));
writeFileSync(new URL('./native-center/graph.json',import.meta.url),JSON.stringify({modules,watchFiles:this.getWatchFiles()},null,2));
}}},...base.plugins]};
