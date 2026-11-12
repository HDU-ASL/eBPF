<script setup lang="ts">
defineProps<{name?:string}>();
const paths:Record<string,string>={
 shield:'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4',
 grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 server:'M4 3h16v7H4z M4 14h16v7H4z M7 6h.01 M7 17h.01 M11 6h6 M11 17h6',
 search:'M21 21l-5-5 M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0',
 alert:'M12 3 2 21h20L12 3Z M12 9v5 M12 17h.01',
 sliders:'M4 3v8 M4 15v6 M12 3v3 M12 10v11 M20 3v12 M20 19v2 M1 11h6 M9 6h6 M17 15h6',
 play:'M8 5v14l12-7L8 5Z',
 queue:'M8 5h13 M8 12h13 M8 19h13 M3 5h.01 M3 12h.01 M3 19h.01',
 refresh:'M20 7v5h-5 M4 17v-5h5 M6 7a7 7 0 0 1 12-1l2 3 M4 15l2 3a7 7 0 0 0 12-1',
 arrow:'M5 12h14 M14 7l5 5-5 5',
 back:'M19 12H5 M10 7l-5 5 5 5',
 check:'M5 12l4 4L19 6',
 file:'M14 2H5v20h14V7l-5-5Z M14 2v6h5 M8 12h8 M8 16h6',
 logout:'M9 4H4v16h5 M10 12h11 M17 8l4 4-4 4',
 close:'M6 6l12 12 M6 18 18 6',
 clock:'M12 8v5l3 2 M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0',
 download:'M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5',
 link:'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2 M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'
};
</script>
<template><svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="paths[name||'shield']||paths.shield"/></svg></template>
