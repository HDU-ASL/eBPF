<script setup lang="ts">
import {computed} from 'vue';
import UiIcon from './UiIcon.vue';

const props=defineProps<{
 page:number;
 pageSize:number;
 count:number;
 knownPages:number;
 busy:boolean;
 label:string;
}>();
const emit=defineEmits<{
 page:[value:number];
 size:[value:20|50|100];
}>();
const pageSizes=[20,50,100] as const;
const visiblePages=computed(()=>{
 const start=Math.max(1,props.page-2),end=Math.min(props.knownPages,props.page+2);
 return Array.from({length:Math.max(0,end-start+1)},(_,index)=>start+index);
});
function choosePage(value:number){
 if(props.busy||value===props.page||value<1||value>props.knownPages)return;
 emit('page',value);
}
function changeSize(event:Event){
 const select=event.target as HTMLSelectElement,value=Number(select.value);
 // A request may fail. Keep the select on the committed page size until its
 // successful response causes the parent to update this prop.
 select.value=String(props.pageSize);
 if(props.busy||value===props.pageSize)return;
 if(value===20||value===50||value===100)emit('size',value);
}
</script>

<template>
 <nav class="event-pager" :aria-label="label" :aria-busy="busy">
  <div class="pager-context">
   <span class="pager-summary" aria-live="polite" aria-atomic="true">第 {{page}} 页<span aria-hidden="true"> · </span>本页 {{count}} 条</span>
   <label class="pager-size">每页
    <select :value="pageSize" :disabled="busy" :aria-label="label+'每页条数'" @change="changeSize">
     <option v-for="size in pageSizes" :key="size" :value="size">{{size}} 条</option>
    </select>
   </label>
  </div>
  <div class="pager-controls">
   <button type="button" :disabled="busy||page<=1" @click="choosePage(1)">首页</button>
   <button type="button" :disabled="busy||page<=1" @click="choosePage(page-1)"><UiIcon name="back"/>上一页</button>
   <button v-for="number in visiblePages" :key="number" type="button" class="pager-number" :disabled="busy" :aria-label="'第'+number+'页'" :aria-current="number===page?'page':undefined" @click="choosePage(number)">{{number}}</button>
   <button type="button" :disabled="busy||page>=knownPages" @click="choosePage(page+1)">下一页<UiIcon name="arrow"/></button>
  </div>
 </nav>
</template>

<style scoped>
.event-pager{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px 18px;width:100%;min-width:0;padding:14px 18px;border-top:1px solid rgba(185,164,132,.24);background:rgba(255,252,246,.12);color:var(--muted);font-size:12px;line-height:1.6}
.pager-context,.pager-controls,.pager-size{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.pager-context{gap:8px 20px;min-width:0}
.pager-summary{white-space:nowrap;font-variant-numeric:tabular-nums}
.pager-size{margin:0;color:var(--muted);font-size:12px;line-height:1.6;white-space:nowrap}
.pager-size select{display:inline-block;width:auto;min-width:82px;margin:0;padding:6px 9px;border:1px solid rgba(170,155,132,.35);border-radius:9px;background:rgba(255,252,246,.4);color:var(--ink);font-size:12px;line-height:1.6;box-shadow:inset 0 1px 0 rgba(255,255,255,.6)}
.pager-controls{gap:6px;min-width:0}
.pager-controls button{min-height:36px;padding:7px 11px;border:1px solid rgba(170,155,132,.32);border-radius:9px;background:rgba(255,252,246,.32);color:var(--accent);font-size:12px;font-weight:500;line-height:1.5;box-shadow:inset 0 1px 0 rgba(255,255,255,.6)}
.pager-controls button:hover:not(:disabled){border-color:rgba(73,111,118,.45);background:rgba(227,235,231,.72);color:var(--accent-hover)}
.pager-controls .pager-number{min-width:36px;padding-right:9px;padding-left:9px;font-variant-numeric:tabular-nums}
.pager-controls button[aria-current="page"]{border-color:var(--accent);background:var(--accent);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 2px 5px rgba(52,86,93,.12)}
.pager-controls button[aria-current="page"]:hover:not(:disabled){border-color:var(--accent-hover);background:var(--accent-hover);color:#fff}
.pager-controls :deep(.ui-icon){width:15px;height:15px}
@media(max-width:640px){.event-pager{justify-content:flex-start;padding:12px;gap:10px}.pager-context{justify-content:space-between;width:100%;gap:8px}.pager-controls{width:100%}.pager-controls button{min-height:40px}}
</style>
