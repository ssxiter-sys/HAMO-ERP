const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),DB=require('./db');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hamo-return-'));
try{
 DB.init(path.join(dir,'db.sqlite'));DB.setup('boss','password123','مدير');const a=DB.login('boss','password123');
 const p=DB.api(a,'product',{name:'صنف',cost:10,price:20,qty:10}),c=DB.api(a,'party',{kind:'customer',name:'عميل'});
 DB.api(a,'shift',{operation:'open',opening_cash:100});
 const inv=DB.api(a,'sale',{party_id:c.id,items:[{product_id:p.id,qty:4,price:20}],discount:8,paid:72});
 const line=DB.api(a,'returnable',{invoice_id:inv.id}).lines[0];
 assert.throws(()=>DB.api(a,'saleReturn',{invoice_id:inv.id,items:[{invoice_item_id:line.id,qty:5}],refund:0}));
 const r=DB.api(a,'saleReturn',{invoice_id:inv.id,items:[{invoice_item_id:line.id,qty:2}],refund:36});
 assert.equal(r.amount,36);assert.equal(DB.api(a,'list',{table:'products'})[0].qty,8);
 assert.throws(()=>DB.api(a,'saleReturn',{invoice_id:inv.id,items:[{invoice_item_id:line.id,qty:3}],refund:0}));
 const profit=DB.api(a,'profitReport');assert.equal(profit.revenue,36);assert.equal(profit.cost,20);assert.equal(profit.net,16);
 const shift=DB.api(a,'shift',{operation:'close',closing_cash:136});assert.equal(shift.difference,0);
 assert.throws(()=>DB.api(a,'saleReturn',{invoice_id:inv.id,items:[{invoice_item_id:line.id,qty:1}],refund:20}));
 console.log('PASS: partial return, stock, over-return protection, net profit, cash shift, closed-shift refund protection');
}finally{DB.close();fs.rmSync(dir,{recursive:true,force:true});}
