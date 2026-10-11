import fs from 'node:fs';
import {compile} from 'json-schema-to-typescript';
const schema=JSON.parse(fs.readFileSync('../contracts/event.v1.schema.json','utf8'));
const text=await compile(schema,'EventV1',{bannerComment:'/* Generated from contracts/event.v1.schema.json. Run pnpm generate-types. */'});
fs.mkdirSync('src/types',{recursive:true});fs.writeFileSync('src/types/event.ts',text);
