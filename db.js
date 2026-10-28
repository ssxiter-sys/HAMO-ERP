const {DatabaseSync}=require('node:sqlite');
const crypto=require('node:crypto');
const fs=require('node:fs');
let db, databasePath;
const hash=(p,s)=>crypto.scryptSync(p,s,64).toString('hex');
function init(path){databasePath=path;db=new DatabaseSync(path);db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','cashier','storekeeper','accountant')), salt TEXT NOT NULL, passhash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, sku TEXT UNIQUE, name TEXT NOT NULL, unit TEXT NOT NULL DEFAULT 'قطعة', cost REAL NOT NULL DEFAULT 0 CHECK(cost>=0), price REAL NOT NULL DEFAULT 0 CHECK(price>=0), qty REAL NOT NULL DEFAULT 0 CHECK(qty>=0), min_qty REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS parties(id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('customer','supplier')), name TEXT NOT NULL, phone TEXT DEFAULT '', opening_balance REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('sale','purchase')), party_id INTEGER REFERENCES parties(id), user_id INTEGER NOT NULL REFERENCES users(id), total REAL NOT NULL, paid REAL NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS invoice_items(id INTEGER PRIMARY KEY, invoice_id INTEGER NOT NULL REFERENCES invoices(id), product_id INTEGER NOT NULL REFERENCES products(id), qty REAL NOT NULL, price REAL NOT NULL, cost_at_sale REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY, title TEXT NOT NULL, amount REAL NOT NULL CHECK(amount>0), user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY, party_id INTEGER NOT NULL REFERENCES parties(id), amount REAL NOT NULL CHECK(amount>0), user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS stock_movements(id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id), delta REAL NOT NULL, reason TEXT NOT NULL, ref_id INTEGER, user_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, detail TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS expense_categories(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS opening_entries(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,ref_id INTEGER,amount REAL NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id),created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY,actor_id INTEGER NOT NULL,manager_id INTEGER NOT NULL,operation TEXT NOT NULL,detail TEXT,created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS sale_returns(id INTEGER PRIMARY KEY, invoice_id INTEGER NOT NULL REFERENCES invoices(id), user_id INTEGER NOT NULL REFERENCES users(id), amount REAL NOT NULL CHECK(amount>=0), refund REAL NOT NULL CHECK(refund>=0), cost_reversed REAL NOT NULL CHECK(cost_reversed>=0), shift_id INTEGER REFERENCES shifts(id), created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));
CREATE TABLE IF NOT EXISTS sale_return_items(id INTEGER PRIMARY KEY, return_id INTEGER NOT NULL REFERENCES sale_returns(id), invoice_item_id INTEGER NOT NULL REFERENCES invoice_items(id), qty REAL NOT NULL CHECK(qty>0), amount REAL NOT NULL, cost_reversed REAL NOT NULL);
CREATE TABLE IF NOT EXISTS shifts(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),opening_cash REAL NOT NULL DEFAULT 0,closing_cash REAL,expected_cash REAL,opened_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),closed_at TEXT);
`);
for(const category of ['إيجار','كهرباء','نقل','رواتب','صيانة','أخرى'])db.prepare('INSERT OR IGNORE INTO expense_categories(name) VALUES(?)').run(category);
for(const statement of ["ALTER TABLE expenses ADD COLUMN category_id INTEGER REFERENCES expense_categories(id)", "ALTER TABLE users ADD COLUMN max_discount REAL NOT NULL DEFAULT 100", "ALTER TABLE invoices ADD COLUMN discount REAL NOT NULL DEFAULT 0", "ALTER TABLE invoices ADD COLUMN shift_id INTEGER REFERENCES shifts(id)", "ALTER TABLE approvals ADD COLUMN used_invoice_id INTEGER REFERENCES invoices(id)", "ALTER TABLE expenses ADD COLUMN shift_id INTEGER REFERENCES shifts(id)", "ALTER TABLE payments ADD COLUMN shift_id INTEGER REFERENCES shifts(id)"]){try{db.exec(statement)}catch(e){if(!String(e.message).includes('duplicate column'))throw e;}}return db;}
const one=(sql,...p)=>db.prepare(sql).get(...p);
const all=(sql,...p)=>db.prepare(sql).all(...p);
const run=(sql,...p)=>db.prepare(sql).run(...p);
function setup(username,password,name){if(one('SELECT count(*) n FROM users').n)throw Error('تم إعداد المدير بالفعل');if(!username.trim()||password.length<8)throw Error('اسم المستخدم مطلوب وكلمة المرور 8 أحرف على الأقل');const salt=crypto.randomBytes(16).toString('hex');run('INSERT INTO users(username,name,role,salt,passhash) VALUES(?,?,?,?,?)',username.trim(),name.trim()||'المدير','admin',salt,hash(password,salt));}
function login(username,password){const u=one('SELECT * FROM users WHERE username=? AND active=1',username);if(!u||!crypto.timingSafeEqual(Buffer.from(u.passhash,'hex'),Buffer.from(hash(password,u.salt),'hex')))throw Error('بيانات الدخول غير صحيحة');return {id:u.id,username:u.username,name:u.name,role:u.role};}
const permissions={admin:['*'],cashier:['read','sale','party','shift'],storekeeper:['read','product','purchase','party','stock'],accountant:['read','party','expense','payment']};
function allowed(user,action){const current=user&&one('SELECT role,active FROM users WHERE id=?',user.id);if(!current||!current.active)throw Error('الحساب غير نشط، يرجى تسجيل الدخول مرة أخرى');user.role=current.role;if(!(permissions[user.role]||[]).some(p=>p==='*'||p===action))throw Error('ليس لديك صلاحية لهذه العملية');}
function audit(user,action,detail=''){run('INSERT INTO audit(user_id,action,detail) VALUES(?,?,?)',user.id,action,String(detail));}
function api(user,action,data={}){
  allowed(user,['dashboard','list','categories','supplierStatement','profitReport','returnable','returns'].includes(action)?'read':['categoryAdd','opening','approve'].includes(action)?'read':action);
  if(action==='categories')return all('SELECT * FROM expense_categories ORDER BY id');
  if(action==='categoryAdd'){
    if(user.role!=='admin')throw Error('للمدير فقط');const name=String(data.name||'').trim();if(!name)throw Error('اسم التصنيف مطلوب');
    const r=run('INSERT INTO expense_categories(name) VALUES(?)',name);audit(user,'categoryAdd',name);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='opening'){
    if(user.role!=='admin')throw Error('للمدير فقط');
    const amount=Number(data.amount),kind=String(data.kind||'');if(!Number.isFinite(amount)||amount<0||!['cash','party'].includes(kind))throw Error('رصيد غير صحيح');
    if(kind==='party'&&!one('SELECT id FROM parties WHERE id=?',Number(data.ref_id)))throw Error('الطرف غير موجود');
    db.exec('BEGIN IMMEDIATE');try{
      if(kind==='party')run('UPDATE parties SET opening_balance=opening_balance+? WHERE id=?',amount,Number(data.ref_id));
      const r=run('INSERT INTO opening_entries(kind,ref_id,amount,user_id) VALUES(?,?,?,?)',kind,kind==='party'?Number(data.ref_id):null,amount,user.id);
      audit(user,'opening',JSON.stringify({kind,amount,ref_id:data.ref_id}));db.exec('COMMIT');return {id:Number(r.lastInsertRowid)};
    }catch(e){db.exec('ROLLBACK');throw e;}
  }
  if(action==='supplierStatement'){
    if(user.role!=='admin'&&user.role!=='accountant')throw Error('ليس لديك صلاحية');
    const party=one("SELECT * FROM parties WHERE id=? AND kind='supplier'",Number(data.party_id));if(!party)throw Error('المورد غير موجود');
    const invoices=all("SELECT id,created_at,total,paid FROM invoices WHERE kind='purchase' AND party_id=? ORDER BY id",party.id);
    const payments=all('SELECT id,created_at,amount FROM payments WHERE party_id=? ORDER BY id',party.id);
    const balance=party.opening_balance+invoices.reduce((a,x)=>a+x.total-x.paid,0)-payments.reduce((a,x)=>a+x.amount,0);
    return {party,invoices,payments,balance:Math.round(balance*100)/100};
  }
  if(action==='returnable'){
    if(!['admin','accountant'].includes(user.role))throw Error('ليس لديك صلاحية');
    const inv=one("SELECT i.*,p.name customer FROM invoices i LEFT JOIN parties p ON p.id=i.party_id WHERE i.id=? AND i.kind='sale'",Number(data.invoice_id));
    if(!inv)throw Error('فاتورة البيع غير موجودة');
    const lines=all(`SELECT ii.id,pr.name,ii.qty,ii.price,ii.cost_at_sale,
      coalesce((SELECT sum(ri.qty) FROM sale_return_items ri WHERE ri.invoice_item_id=ii.id),0) returned
      FROM invoice_items ii JOIN products pr ON pr.id=ii.product_id WHERE ii.invoice_id=?`,inv.id);
    const previous=one('SELECT coalesce(sum(amount),0) amount,coalesce(sum(refund),0) refund FROM sale_returns WHERE invoice_id=?',inv.id);
    return {invoice:inv,lines,previous};
  }
  if(action==='returns'){
    if(!['admin','accountant'].includes(user.role))throw Error('ليس لديك صلاحية');
    return all('SELECT r.id,r.invoice_id,r.amount,r.refund,r.created_at,u.name employee FROM sale_returns r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 200');
  }
  if(action==='saleReturn'){
    if(user.role!=='admin')throw Error('المرتجعات للمدير فقط');
    const inv=one("SELECT * FROM invoices WHERE id=? AND kind='sale'",Number(data.invoice_id));
    if(!inv)throw Error('فاتورة البيع غير موجودة');
    const entries=data.items;if(!Array.isArray(entries)||!entries.length)throw Error('اختر أصنافًا للمرتجع');
    const seen=new Set(),prepared=[];
    const gross=one('SELECT coalesce(sum(qty*price),0) n FROM invoice_items WHERE invoice_id=?',inv.id).n;
    if(gross<=0)throw Error('فاتورة غير قابلة للمرتجع');
    let amount=0,costReversed=0;
    db.exec('BEGIN IMMEDIATE');try{
      for(const entry of entries){const id=Number(entry.invoice_item_id),qty=Number(entry.qty);
        if(!Number.isSafeInteger(id)||seen.has(id)||!Number.isFinite(qty)||qty<=0)throw Error('كمية المرتجع غير صحيحة');seen.add(id);
        const line=one('SELECT * FROM invoice_items WHERE id=? AND invoice_id=?',id,inv.id);
        if(!line)throw Error('الصنف غير تابع للفاتورة');
        const already=one('SELECT coalesce(sum(qty),0) n FROM sale_return_items WHERE invoice_item_id=?',id).n;
        if(qty>line.qty-already+0.0000001)throw Error('كمية المرتجع أكبر من المتاح');
        const net=qty*line.price*(inv.total/gross),cost=qty*line.cost_at_sale;
        prepared.push({line,qty,net,cost});amount+=net;costReversed+=cost;
      }
      amount=Math.round(amount*100)/100;costReversed=Math.round(costReversed*100)/100;
      const previous=one('SELECT coalesce(sum(amount),0) amount,coalesce(sum(refund),0) refund FROM sale_returns WHERE invoice_id=?',inv.id);
      if(amount>inv.total-previous.amount+0.011)throw Error('قيمة المرتجع تتجاوز المتبقي');
      const refund=Number(data.refund||0);
      if(!Number.isFinite(refund)||refund<0||refund>amount+0.001||refund>inv.paid-previous.refund+0.001)throw Error('المبلغ المسترد نقدًا غير صحيح');
      if(!inv.party_id&&refund<amount-0.01)throw Error('الفاتورة النقدية دون عميل تحتاج استرداد القيمة بالكامل');
      const shift=one('SELECT id FROM shifts WHERE user_id=? AND closed_at IS NULL',user.id);
      if(refund>0&&!shift)throw Error('افتح وردية المدير قبل رد النقدية');
      const r=run('INSERT INTO sale_returns(invoice_id,user_id,amount,refund,cost_reversed,shift_id) VALUES(?,?,?,?,?,?)',inv.id,user.id,amount,refund,costReversed,shift?.id||null);
      const returnId=Number(r.lastInsertRowid);
      for(const x of prepared){run('INSERT INTO sale_return_items(return_id,invoice_item_id,qty,amount,cost_reversed) VALUES(?,?,?,?,?)',returnId,x.line.id,x.qty,x.net,x.cost);run('UPDATE products SET qty=qty+? WHERE id=?',x.qty,x.line.product_id);run('INSERT INTO stock_movements(product_id,delta,reason,ref_id,user_id) VALUES(?,?,?,?,?)',x.line.product_id,x.qty,'sale_return',returnId,user.id);}
      audit(user,'saleReturn',JSON.stringify({returnId,invoice_id:inv.id,amount,refund}));db.exec('COMMIT');return {id:returnId,amount,refund};
    }catch(e){db.exec('ROLLBACK');throw e;}
  }
  if(action==='profitReport'){
    if(user.role!=='admin'&&user.role!=='accountant')throw Error('ليس لديك صلاحية');
    const gross=one("SELECT coalesce(sum(i.total),0) revenue FROM invoices i WHERE i.kind='sale'").revenue;
    const returns=one('SELECT coalesce(sum(amount),0) n FROM sale_returns').n;
    const refunds=one('SELECT coalesce(sum(refund),0) n FROM sale_returns').n;
    const cost=one("SELECT coalesce(sum(ii.qty*ii.cost_at_sale),0) n FROM invoice_items ii JOIN invoices i ON i.id=ii.invoice_id WHERE i.kind='sale'").n;
    const reversedCost=one('SELECT coalesce(sum(cost_reversed),0) n FROM sale_returns').n;
    const expenses=one('SELECT coalesce(sum(amount),0) n FROM expenses').n;
    const revenue=Math.round((gross-returns)*100)/100,netCost=Math.round((cost-reversedCost)*100)/100;
    return {gross,returns,refunds,revenue,cost:netCost,expenses,net:Math.round((revenue-netCost-expenses)*100)/100,note:'ربح تشغيلي تقديري بعد مرتجعات المبيعات، قبل الضرائب والإهلاك والتسويات الأخرى. يعتمد على تكلفة الصنف المسجلة وقت البيع.'};
  }
  if(action==='approve'){
    const manager=one("SELECT * FROM users WHERE username=? AND role='admin' AND active=1",String(data.username||''));
    if(!manager||!crypto.timingSafeEqual(Buffer.from(manager.passhash,'hex'),Buffer.from(hash(String(data.password||''),manager.salt),'hex')))throw Error('اعتماد المدير غير صحيح');
    const operation=String(data.operation||'');if(!['price_override','discount_override','invoice_cancel'].includes(operation))throw Error('عملية غير مسموحة');
    const r=run('INSERT INTO approvals(actor_id,manager_id,operation,detail) VALUES(?,?,?,?)',user.id,manager.id,operation,String(data.detail||''));audit(user,'approval',JSON.stringify({operation,manager_id:manager.id}));return {id:Number(r.lastInsertRowid)};
  }
  if(action==='shift'){
    if(user.role!=='cashier'&&user.role!=='admin')throw Error('هذه الوظيفة للكاشير أو المدير');
    const open=one('SELECT * FROM shifts WHERE user_id=? AND closed_at IS NULL ORDER BY id DESC LIMIT 1',user.id);
    if(data.operation==='status')return open||null;
    if(data.operation==='open'){
      if(open)throw Error('هناك وردية مفتوحة');const opening=Number(data.opening_cash);
      if(!Number.isFinite(opening)||opening<0)throw Error('رصيد البداية غير صحيح');
      const r=run('INSERT INTO shifts(user_id,opening_cash) VALUES(?,?)',user.id,opening);audit(user,'shift_open',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
    }
    if(data.operation==='close'){
      if(!open)throw Error('لا توجد وردية مفتوحة');
      const cash=Number(data.closing_cash);if(!Number.isFinite(cash)||cash<0)throw Error('قيمة النقدية غير صحيحة');
      const salesCash=one("SELECT coalesce(sum(paid),0) n FROM invoices WHERE kind='sale' AND shift_id=?",open.id).n;
      const purchaseCash=one("SELECT coalesce(sum(paid),0) n FROM invoices WHERE kind='purchase' AND shift_id=?",open.id).n;
      const receipts=one("SELECT coalesce(sum(p.amount),0) n FROM payments p JOIN parties t ON t.id=p.party_id WHERE p.shift_id=? AND t.kind='customer'",open.id).n;
      const supplierPayments=one("SELECT coalesce(sum(p.amount),0) n FROM payments p JOIN parties t ON t.id=p.party_id WHERE p.shift_id=? AND t.kind='supplier'",open.id).n;
      const expensesCash=one('SELECT coalesce(sum(amount),0) n FROM expenses WHERE shift_id=?',open.id).n;
      const returnedCash=one('SELECT coalesce(sum(refund),0) n FROM sale_returns WHERE shift_id=?',open.id).n;
      const expected=Math.round((open.opening_cash+salesCash+receipts-purchaseCash-supplierPayments-expensesCash-returnedCash)*100)/100;
      run("UPDATE shifts SET closing_cash=?,expected_cash=?,closed_at=datetime('now','localtime') WHERE id=?",cash,expected,open.id);audit(user,'shift_close',JSON.stringify({id:open.id,expected,cash}));return {expected,difference:cash-expected};
    }
    throw Error('عملية وردية غير معروفة');
  }
  if(action==='employeeSales'){
    if(user.role!=='admin')throw Error('للمدير فقط');
    const day=String(data.date||new Date().toLocaleDateString('en-CA'));
    if(!/^\d{4}-\d{2}-\d{2}$/.test(day))throw Error('التاريخ غير صحيح');
    return all("SELECT i.id,i.created_at,i.total,i.paid,i.discount,u.name employee,p.name customer,coalesce(group_concat(pr.name||' × '||ii.qty,'، '),'') items FROM invoices i JOIN users u ON u.id=i.user_id LEFT JOIN parties p ON p.id=i.party_id LEFT JOIN invoice_items ii ON ii.invoice_id=i.id LEFT JOIN products pr ON pr.id=ii.product_id WHERE i.kind='sale' AND date(i.created_at)=? GROUP BY i.id ORDER BY i.id DESC",day);
  }
  if(action==='discountLimit'){
    if(user.role!=='admin')throw Error('للمدير فقط');const amount=Number(data.amount);
    if(!Number.isFinite(amount)||amount<0)throw Error('حد الخصم غير صحيح');
    if(!one('SELECT id FROM users WHERE id=?',Number(data.id)))throw Error('الموظف غير موجود');
    run('UPDATE users SET max_discount=? WHERE id=?',amount,Number(data.id));audit(user,'discount_limit',JSON.stringify({id:data.id,amount}));return {ok:true};
  }
  if(action==='dashboard'&&user.role==='cashier')return {products:one('SELECT count(*) n FROM products').n,low:one('SELECT count(*) n FROM products WHERE qty<=min_qty').n,customers:one("SELECT count(*) n FROM parties WHERE kind='customer'").n,sales:one("SELECT coalesce(sum(total),0) n FROM invoices WHERE kind='sale' AND user_id=?",user.id).n,purchases:0,expenses:0,recent:all("SELECT i.*,u.name user_name,p.name party_name FROM invoices i JOIN users u ON u.id=i.user_id LEFT JOIN parties p ON p.id=i.party_id WHERE i.kind='sale' AND i.user_id=? ORDER BY i.id DESC LIMIT 12",user.id)};
  if(action==='dashboard'){
    const n=s=>one(s).n;
    return {products:n('SELECT count(*) n FROM products'),low:n('SELECT count(*) n FROM products WHERE qty<=min_qty'),customers:n("SELECT count(*) n FROM parties WHERE kind='customer'"),sales:n("SELECT coalesce(sum(total),0) n FROM invoices WHERE kind='sale'"),purchases:n("SELECT coalesce(sum(total),0) n FROM invoices WHERE kind='purchase'"),expenses:n('SELECT coalesce(sum(amount),0) n FROM expenses'),recent:all('SELECT i.*,u.name user_name,p.name party_name FROM invoices i JOIN users u ON u.id=i.user_id LEFT JOIN parties p ON p.id=i.party_id ORDER BY i.id DESC LIMIT 12')};
  }
  if(action==='list'){
    const queries={products:user.role==='cashier'?'SELECT id,sku,name,unit,price,qty,min_qty FROM products ORDER BY id DESC':'SELECT * FROM products ORDER BY id DESC',parties:user.role==='cashier'?'SELECT id,kind,name,phone FROM parties ORDER BY id DESC':'SELECT * FROM parties ORDER BY id DESC',invoices:'SELECT i.*,p.name party_name,u.name user_name FROM invoices i LEFT JOIN parties p ON p.id=i.party_id JOIN users u ON u.id=i.user_id ORDER BY i.id DESC LIMIT 300',expenses:'SELECT * FROM expenses ORDER BY id DESC LIMIT 300',users:'SELECT id,username,name,role,active,max_discount FROM users ORDER BY id DESC',payments:'SELECT p.*,a.name party_name FROM payments p JOIN parties a ON a.id=p.party_id ORDER BY p.id DESC',audit:'SELECT a.id,a.action,a.detail,a.created_at,coalesce(u.name, u.username) user_name FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 500',movements:'SELECT m.*,p.name product_name FROM stock_movements m JOIN products p ON p.id=m.product_id ORDER BY m.id DESC LIMIT 300'};
    if(user.role==='cashier'&&!['products','parties'].includes(data.table))throw Error('هذه البيانات غير متاحة للكاشير');
    if(!queries[data.table])throw Error('جدول غير معروف');if(['users','audit'].includes(data.table))allowed(user,'users');return all(queries[data.table]);
  }
  if(action==='product'){
    if(!String(data.name||'').trim())throw Error('اسم الصنف مطلوب');let cost=Number(data.cost),price=Number(data.price),qty=Number(data.qty),min=Number(data.min_qty||0);if([cost,price,qty,min].some(x=>!Number.isFinite(x)||x<0))throw Error('القيم غير صحيحة');const r=run('INSERT INTO products(sku,name,unit,cost,price,qty,min_qty) VALUES(?,?,?,?,?,?,?)',String(data.sku||'').trim()||null,data.name.trim(),data.unit||'قطعة',cost,price,qty,min);audit(user,'product',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='party'){
    if(!['customer','supplier'].includes(data.kind)||!String(data.name||'').trim())throw Error('بيانات العميل/المورد غير صحيحة');const r=run('INSERT INTO parties(kind,name,phone,opening_balance) VALUES(?,?,?,?)',data.kind,data.name.trim(),data.phone||'',Number(data.opening_balance)||0);audit(user,'party',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='users'){
    if(user.role!=='admin')throw Error('للمدير فقط');if(!['admin','cashier','storekeeper','accountant'].includes(data.role)||String(data.password||'').length<8)throw Error('دور غير صحيح أو كلمة مرور قصيرة');const salt=crypto.randomBytes(16).toString('hex');const r=run('INSERT INTO users(username,name,role,salt,passhash) VALUES(?,?,?,?,?)',String(data.username).trim(),String(data.name).trim(),data.role,salt,hash(data.password,salt));audit(user,'users',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='userUpdate'){
    if(user.role!=='admin')throw Error('للمدير فقط');
    const id=Number(data.id), target=one('SELECT id,role,active FROM users WHERE id=?',id);
    if(!target)throw Error('الموظف غير موجود');
    if(id===user.id)throw Error('لا يمكنك تعديل صلاحية أو حالة حسابك الحالي');
    if(data.operation==='toggle'){
      const active=target.active?0:1;
      if(target.role==='admin'&&!active&&one("SELECT count(*) n FROM users WHERE role='admin' AND active=1").n<=1)throw Error('يجب الإبقاء على مدير نشط');
      run('UPDATE users SET active=? WHERE id=?',active,id);
    }else if(data.operation==='role'){
      if(!['admin','cashier','storekeeper','accountant'].includes(data.role))throw Error('دور غير صحيح');
      if(target.role==='admin'&&data.role!=='admin'&&one("SELECT count(*) n FROM users WHERE role='admin' AND active=1").n<=1)throw Error('يجب الإبقاء على مدير نشط');
      run('UPDATE users SET role=? WHERE id=?',data.role,id);
    }else if(data.operation==='password'){
      if(String(data.password||'').length<8)throw Error('كلمة المرور يجب ألا تقل عن 8 أحرف');
      const salt=crypto.randomBytes(16).toString('hex');run('UPDATE users SET salt=?,passhash=? WHERE id=?',salt,hash(data.password,salt),id);
    }else throw Error('عملية غير معروفة');
    audit(user,'userUpdate',JSON.stringify({id,operation:data.operation,role:data.operation==='role'?data.role:undefined}));return {ok:true};
  }
  if(action==='expense'){
    if(!String(data.title||'').trim()||!(Number(data.amount)>0))throw Error('بيانات المصروف غير صحيحة');const cat=Number(data.category_id||0);if(cat&&!one('SELECT id FROM expense_categories WHERE id=?',cat))throw Error('تصنيف غير موجود');const r=run('INSERT INTO expenses(title,amount,user_id,category_id,shift_id) VALUES(?,?,?,?,?)',data.title.trim(),Number(data.amount),user.id,cat||null,one('SELECT id FROM shifts WHERE user_id=? AND closed_at IS NULL',user.id)?.id||null);audit(user,'expense',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='payment'){
    if(!(Number(data.amount)>0)||!one('SELECT id FROM parties WHERE id=?',Number(data.party_id)))throw Error('بيانات التحصيل غير صحيحة');const r=run('INSERT INTO payments(party_id,amount,user_id,shift_id) VALUES(?,?,?,?)',Number(data.party_id),Number(data.amount),user.id,one('SELECT id FROM shifts WHERE user_id=? AND closed_at IS NULL',user.id)?.id||null);audit(user,'payment',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
  }
  if(action==='stock'){
    const delta=Number(data.delta),p=one('SELECT * FROM products WHERE id=?',Number(data.product_id));if(!p||!Number.isFinite(delta)||delta===0||p.qty+delta<0)throw Error('حركة مخزون غير صحيحة');db.exec('BEGIN IMMEDIATE');try{run('UPDATE products SET qty=qty+? WHERE id=?',delta,p.id);run('INSERT INTO stock_movements(product_id,delta,reason,user_id) VALUES(?,?,?,?)',p.id,delta,String(data.reason||'تسوية جرد'),user.id);audit(user,'stock',p.id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}return {ok:true};
  }
  if(action==='sale'||action==='purchase'){
    const items=data.items;if(user.role==='cashier'&&action==='sale'&&!one('SELECT id FROM shifts WHERE user_id=? AND closed_at IS NULL',user.id))throw Error('افتح وردية أولًا');if(!Array.isArray(items)||!items.length)throw Error('أضف صنفًا واحدًا على الأقل');if(data.party_id&&(!one('SELECT id FROM parties WHERE id=? AND kind=?',Number(data.party_id),action==='sale'?'customer':'supplier')))throw Error('نوع العميل أو المورد غير صحيح');
    db.exec('BEGIN IMMEDIATE');try{
      let total=0;const prepared=[];
      for(const item of items){const p=one('SELECT * FROM products WHERE id=?',Number(item.product_id)),qty=Number(item.qty),price=Number(item.price);if(!p||!Number.isFinite(qty)||qty<=0||!Number.isFinite(price)||price<0)throw Error('بيانات الصنف غير صحيحة');if(action==='sale'&&user.role!=='admin'&&price!==p.price)prepared.priceOverride=true;if(action==='sale'&&p.qty<qty)throw Error('الكمية غير كافية: '+p.name);if(action==='sale'&&prepared.filter(x=>x.p.id===p.id).reduce((n,x)=>n+x.qty,0)+qty>p.qty)throw Error('الكمية غير كافية: '+p.name);total+=qty*price;prepared.push({p,qty,price});}
      total=Math.round(total*100)/100;
      const discount=action==='sale'?Number(data.discount||0):0;
      if(!Number.isFinite(discount)||discount<0||discount>total)throw Error('قيمة الخصم غير صحيحة');
      const limit=one('SELECT max_discount FROM users WHERE id=?',user.id).max_discount;
      const approvals=[];
      function requireApproval(operation){
        const ids=Array.isArray(data.approval_ids)?data.approval_ids:[];
        const matches=ids.map(Number).filter(Number.isSafeInteger).map(id=>one('SELECT * FROM approvals WHERE id=? AND actor_id=? AND operation=? AND used_invoice_id IS NULL',id,user.id,operation)).filter(Boolean);
        if(matches.length!==1||approvals.some(x=>x.id===matches[0].id))throw Error('مطلوب موافقة مدير جديدة لهذه العملية: '+operation);
        approvals.push(matches[0]);
      }
      if(user.role!=='admin'){
        if(discount>limit)requireApproval('discount_override');
        if(prepared.priceOverride)requireApproval('price_override');
      }
      total=Math.round((total-discount)*100)/100;const paid=Number(data.paid);if(!Number.isFinite(paid)||paid<0||paid>total)throw Error('المدفوع غير صحيح');if(paid<total&&!data.party_id)throw Error('اختر عميلًا أو موردًا للفواتير الآجلة');
      const shift=one('SELECT id FROM shifts WHERE user_id=? AND closed_at IS NULL ORDER BY id DESC LIMIT 1',user.id);const r=run('INSERT INTO invoices(kind,party_id,user_id,total,paid,discount,shift_id) VALUES(?,?,?,?,?,?,?)',action==='sale'?'sale':'purchase',data.party_id?Number(data.party_id):null,user.id,total,paid,discount,shift?.id||null);const id=Number(r.lastInsertRowid);
      for(const {p,qty,price} of prepared){run('INSERT INTO invoice_items(invoice_id,product_id,qty,price,cost_at_sale) VALUES(?,?,?,?,?)',id,p.id,qty,price,p.cost);const delta=action==='sale'?-qty:qty;run('UPDATE products SET qty=qty+?'+(action==='purchase'?',cost=?':'')+' WHERE id=?',...(action==='purchase'?[delta,price,p.id]:[delta,p.id]));run('INSERT INTO stock_movements(product_id,delta,reason,ref_id,user_id) VALUES(?,?,?,?,?)',p.id,delta,action,id,user.id);}
      for(const approval of approvals)run('UPDATE approvals SET used_invoice_id=? WHERE id=? AND used_invoice_id IS NULL',id,approval.id);audit(user,action,id);db.exec('COMMIT');return {id,total};
    }catch(e){db.exec('ROLLBACK');throw e;}
  }
  throw Error('عملية غير معروفة');
}
function firstRun(){return one('SELECT count(*) n FROM users').n===0;}
function checkpoint(){db.exec('PRAGMA wal_checkpoint(TRUNCATE)');}
function close(){if(db){db.close();db=undefined;}}
function backup(dest){if(fs.existsSync(dest))throw Error('ملف النسخة الاحتياطية موجود بالفعل');const escaped=String(dest).replace(/'/g,"''");try{db.exec("VACUUM INTO '"+escaped+"'");const copy=new DatabaseSync(dest);try{const check=copy.prepare('PRAGMA integrity_check').get();if(check.integrity_check!=='ok')throw Error('فشل فحص سلامة النسخة الاحتياطية');}finally{copy.close();}}catch(e){try{fs.unlinkSync(dest)}catch{}throw e;}}
module.exports={init,setup,login,api,firstRun,checkpoint,backup,close};
