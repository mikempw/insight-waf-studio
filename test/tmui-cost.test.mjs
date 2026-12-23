// Synthetic planning only. Template declarations need not be reachable together.
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';

function binaryRows(n){
 const cols=Array.from({length:n},(_,i)=>i);
 const rows=[cols.map(()=>0),cols.map(()=>1)];
 for(let bit=1;bit<n;bit*=2){
   const row=cols.map(i=>Number(Boolean(i&bit)));
   rows.push(row,row.map(x=>1-x));
 }
 return rows;
}

test('static TMUI estimate covers all binary pairs within each template',()=>{
 const lines=readFileSync('test/tmui-count.txt','utf8').trim().split(/\r?\n/);
 const widths=lines.filter(l=>l.startsWith('size ')).flatMap(l=>{
   const [,n,count]=l.split(' ').map(Number);
   return Array(count).fill(n);
 });
 let controls=0,all=0n,pairs=0,total=0;
 for(const n of widths){
   const rows=binaryRows(n);
   controls+=n;
   all+=2n**BigInt(n);
   total+=rows.length;
   for(let i=0;i<n;i++){
     assert.equal(new Set(rows.map(row=>row[i])).size,2);
     for(let j=0;j<i;j++){
       assert.equal(new Set(rows.map(row=>2*row[i]+row[j])).size,4);
       pairs+=4;
     }
   }
 }
 assert.deepEqual([widths.length,controls,all,pairs,total],[124,953,4503634334893144n,28960,862]);
});
