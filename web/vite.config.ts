import {defineConfig} from 'vite';
import vue from '@vitejs/plugin-vue';
export default defineConfig({plugins:[vue()],server:{port:5173,strictPort:true,proxy:{'/api':{target:process.env.HOSTSEC_API_PROXY||'http://127.0.0.1:8000',changeOrigin:true,ws:true}}},build:{sourcemap:false}});
