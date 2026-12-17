import base from './vite.config.mjs';
import {fileURLToPath} from 'node:url';
import {writeFileSync} from 'node:fs';
const kind=process.env.HOMELAB_WIDGET_KIND;
if(!['approval','dashboard'].includes(kind))throw Error('Explicit widget kind required');
const root=fileURLToPath(new URL('./native-approval/generated-'+kind+'/',import.meta.url));
export default {...base,root,plugins:[{name:'approval-provenance',enforce:'pre',generateBundle:{order:'pre',handler(_opts,bundle){
const modules=Object.values(bundle).filter(x=>x.type==='chunk').flatMap(x=>Object.entries(x.modules).filter(([,m])=>m.renderedLength>0).map(([id])=>id));
writeFileSync(new URL('./native-approval/generated-'+kind+'/graph.json',import.meta.url),JSON.stringify({modules,watchFiles:this.getWatchFiles()},null,2));
}}},...base.plugins]};
