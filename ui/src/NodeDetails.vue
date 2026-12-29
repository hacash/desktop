<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from './i18n'
import { desktop, type NodeSnapshot } from './node'
import { readExplorer, saveExplorer } from './explorer'
import type { TxCenterState } from './txCenter'
import { copyWalletText } from './wallet'
const props=defineProps<{ node:NodeSnapshot; tx:TxCenterState; canStart:boolean }>()
defineEmits<{directory:[]}>()
const {locale}=useI18n()
const zh=computed(()=>locale.value==='zh-CN')
const result=ref('')
const busy=ref(false)
async function connect(){
 const url=props.node.url
 if(!url||busy.value)return
 busy.value=true
 result.value=''
 try{
 const {draft}=await readExplorer()
 const ok=await props.tx.selectSource({kind:'next-http',url,label:'Mainnet · localhost',locale:locale.value})
 if(!ok)return
 if(!props.tx.source.value?.chainIdentityVerified)throw Error(zh.value?'未能核验主网':'Could not verify mainnet')
 await saveExplorer({...draft,fullnode_url:url,mode:'none',contract_node_url:null,external_hascan_url:null})
 result.value=zh.value?'钱包和浏览器已连接本机节点。':'Wallet and explorer connected.'
 }catch(e){result.value=String(e)}finally{busy.value=false}
}
const report=computed(()=>JSON.stringify({network:props.node.network,phase:props.node.phase,sync:props.node.sync,height:props.node.height,stable:props.node.stable,freeGiB:props.node.free_gib,peers:props.node.peers?.map(({direction,group,connected_seconds,idle_seconds})=>({direction,group,connected_seconds,idle_seconds}))},null,2))
</script>
<template>
<section class="panel workspace-panel">
 <h2>{{zh?'主网数据与连接':'Mainnet data and connectivity'}}</h2>
 <dl class="wallet-details">
 <div><dt>{{zh?'数据目录':'Data directory'}}</dt><dd><code>{{node.directory}}</code> · {{node.free_gib??'—'}} GiB {{zh?'可用':'free'}} <button class="text-button" :disabled="!desktop||!canStart" @click="$emit('directory')">{{zh?'选择父目录':'Choose parent folder'}}</button></dd></div>
 <div><dt>HTTP</dt><dd>{{node.url}} · {{zh?'仅本机，启动后连接主网，不挖矿':'Loopback only. Start to join mainnet. Mining disabled.'}}</dd></div>
 <div v-if="node.local_peer"><dt>P2P</dt><dd>127.0.0.1:3337 · {{zh?'仅连接本机节点，已关闭节点发现':'Local peer only. Discovery disabled.'}}</dd></div>
 <div v-if="node.sync"><dt>{{zh?'同步状态':'Sync'}}</dt><dd>{{node.sync}} · {{zh?'稳定高度':'Stable'}} #{{node.stable??'—'}} · {{node.timestamp?new Date(node.timestamp*1000).toLocaleString(locale):'—'}}<br/><code>{{node.tip}}</code></dd></div>
 </dl>
 <p class="notice error" v-if="node.free_gib!=null && node.free_gib<5">{{zh?'空间不足，请停止节点并释放磁盘空间。':'Low disk space. Stop the node and free storage.'}}</p>
 <template v-if="node.phase==='running'">
 <details><summary>{{zh?'连接数':'Peers'}} · {{node.peers?.length??'—'}}</summary>
 <p v-for="(p,i) in node.peers" :key="i">{{p.direction}} · {{p.group}} · {{zh?'在线':'Connected'}} {{p.connected_seconds}}s · {{zh?'空闲':'Idle'}} {{p.idle_seconds}}s</p></details>
 <p class="notice" v-if="node.peers?.length===0">{{zh?'等待对端。若长时间无连接，请检查出站网络和防火墙。':'Waiting for peers. Check outbound connectivity and firewall if this persists.'}}</p>
 <p class="notice" v-if="node.stalled">{{zh?'同步中已十分钟没有进展，请检查对端和磁盘。':'Sync stalled for ten minutes. Check peers and disk space.'}}</p>
 <p class="wallet-muted">{{zh?'连接会把钱包和浏览器切到本机节点，关闭外部索引和备用合约节点。不会自动查询观察地址。':'Switch wallet and explorer to this node. Disable indexing and fallback contract service. Addresses stay private until queried.'}}</p>
 <button class="button secondary" :disabled="!desktop||busy||!node.tip" @click="connect">{{zh?'供钱包和浏览器使用':'Use in wallet and explorer'}}</button>
 <p role="status">{{result}}</p>
 </template>
 <details><summary>{{zh?'预览脱敏诊断':'Preview redacted diagnostics'}}</summary><pre>{{report}}</pre><button class="text-button" @click="copyWalletText(report)">{{zh?'复制诊断':'Copy report'}}</button></details>
</section>
</template>
