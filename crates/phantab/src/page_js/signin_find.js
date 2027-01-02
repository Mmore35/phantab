codeAlternative=>{
  // phantab: through the prototypes, never a document's or a form's own properties, which markup such as <img name=body> or <input name=getAttribute> shadows.
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,attr=Element.prototype.getAttribute,contains=Node.prototype.contains,rootOf=Node.prototype.getRootNode,shadowOf=get(Element.prototype,'shadowRoot'),parentOf=get(Node.prototype,'parentElement'),hostOf=get(ShadowRoot.prototype,'host'),baseOf=get(Node.prototype,'baseURI'),doc=k=>get(Document.prototype,k).call(document);
  const qsa=(r,s)=>(r instanceof Document?Document.prototype:DocumentFragment.prototype).querySelectorAll.call(r,s),hostAbove=n=>{const r=rootOf.call(n);return r instanceof ShadowRoot?hostOf.call(r):null;};
  const tagOf=get(Element.prototype,'tagName'),connected=get(Node.prototype,'isConnected'),closest=Element.prototype.closest,visible=Element.prototype.checkVisibility,rectOf=Element.prototype.getBoundingClientRect,inner=el=>el instanceof HTMLElement?get(HTMLElement.prototype,'innerText').call(el):undefined,formOf=el=>el instanceof HTMLFormElement?undefined:el.form;
  const walk=()=>{const roots=[document];for(let i=0;i<roots.length&&i<500;i++)for(const el of qsa(roots[i],'*')){const s=shadowOf.call(el);if(s)roots.push(s);}return roots;};
  const all=s=>walk().flatMap(root=>[...qsa(root,s)]);
  const low=(el,n)=>((el?attr.call(el,n):null)||'').toLowerCase();
  const auto=el=>low(el,'autocomplete').split(/\s+/);
  const named=el=>['name','id','placeholder','aria-label'].map(n=>low(el,n)).join(' ');
  const type=el=>low(el,'type')||'text';
  const shows=el=>{
    if(!connected.call(el)||closest.call(el,'[aria-hidden="true"],[inert]')||!visible.call(el,{opacityProperty:true,visibilityProperty:true}))return false;
    const b=rectOf.call(el);return b.width>=2&&b.height>=2&&b.right+scrollX>0&&b.bottom+scrollY>0&&b.left+scrollX<doc('documentElement').scrollWidth;
  };
  const AUTH_CODE=/(^|[^a-z0-9])(otp|totp|mfa|2fa|tfa|one.?time|verification.?code|verify.?code|auth.?code|authenticator|sms.?code|security.?code)([^a-z0-9]|$)/;
  const USER=/user|login|log.?on|e.?mail|identifier|account|member|customer/,SEARCH=/search|(^| )q( |$)|query/;
  const CARD=/(^| )(card.?(number|num|no)|cc.?(number|num|exp)|cvv|cvc)( |$)/;
  // phantab: GO, AWAY, SIGNUP, PAY and SIGNS are three rows each: the English words; the same in Spanish, French, German, Portuguese, Italian, Dutch and Russian; and in Japanese, Chinese and Korean, which write no spaces, so those match anywhere. \b knows only ASCII letters, so the second row writes the edges of a whole word out. A word added to GO needs its opposites in AWAY, SIGNUP and PAY: they keep a sign-up button, a newsletter box and a button that pays out ("confirmar" is in GO, so "confirmar y pagar" needs "pagar" in PAY). German builds its pay words into longer ones (Zahlungsart, Bezahlvorgang), so those two stems run on to the word's end, and Dutch "betaal" and "betaling" do (betaalmethode, betalingsgegevens). "Kauf" takes only the endings that are a checkout (Kaufabwicklung, Kaufabschluss, Kaufvorgang): Kaufland and Kaufhof are shops. A bank's name is no checkout: Sparkasse by the whole-word rule, Caisse d'Epargne and Cassa di Risparmio by name. French "règlement" is left out: it is a payment and also the rules a sign-up asks you to accept.
  // phantab: the words that hold "registr" are written out whole: "registry", "registrant" and French "enregistrer" (save) are not signing up. "registrar" is Spanish and Portuguese for it ("registrar-se" with its pronoun) and English for who sells a domain, so it counts as a word of a label and not as a piece of a path or of a field's name (/registrar/login). No word for signing up counts in SIGNUP where it says "the address you registered", which is what a sign-in's own field says: ご登録のメールアドレス, 注册邮箱, 가입한 이메일, "e-mail cadastrado", "e-mail d'inscription", "correo de registro", "email di registrazione", "E-Mail der Registrierung", "указанный при регистрации", and the forms beside them ("e-mail do cadastro", "correo del registro", "email della registrazione", 登録しているメールアドレス, 註冊信箱, 가입 이메일, "зарегистрированный e-mail"). The German stems of AWAY that are words of their own start a word: "Hersteller", "Kleinanzeigen", "Beihilfe" and "vermerken" only hold "erstell", "anzeigen", "hilfe" and "merken".
  const any=(...rows)=>({test:t=>rows.some(r=>r.test(t))});
  const GO=any(/\b(sign.?in|log.?in|log.?on|next|continue|submit|verify|confirm|proceed)\b/,
    /(?<![\p{L}\p{N}])(inici(ar|a|e) sesi[oó]n|inici(ar|a|e) sess[ãa]o|entrar?|acc[eé]d(er|ere|e|i)|aceder|acessar|ingresar?|siguiente|contin(uar|uer|[uú]a)|verificar?|confirmar?|(se|me) connecter|connectez-vous|connexion|[sm]['’]identifier|identifiez-vous|suivant|valider|v[ée]rifier|confirmer|anmelden|einloggen|weiter|fortfahren|absenden|best[äa]tigen|[üu]berpr[üu]fen|pr[óo]ximo|avan[çc]ar|seguinte|prosseguir|avanti|conferma|prosegui|inloggen|volgende|doorgaan|verder|verifi[ëe]ren|bevestigen|войти|вход|авторизоваться|далее|продолжить|подтвердить|проверить)(?![\p{L}\p{N}])/u,
    /ログイン|サインイン|次へ|続行|続ける|確認|認証|登录|登入|登錄|登陆|登陸|下一步|继续|繼續|提交|验证|驗證|确认|确定|確定|로그인|다음|계속|제출|확인|인증/);
  const AWAY=any(/\bwith\b|forgot|reset|sign.?up|register|create|join|passkey|security key|google|apple|facebook|microsoft|entra id|github|twitter|amazon|sso|single sign|another|different|cancel|back|help|show|hide|remember|qr|text me|email me|magic|one.?time/,
    /(?<![^\s])(con|avec|mit|com|met|через)(?=\s)|(?<![\p{L}\p{N}])(crea|creare|otr[oa]s?|autres?|andere[rsnm]?|ander|outr[oa]s?|altr[oa]|друг(ой|им|ого|ую))(?![\p{L}\p{N}])|olvid|oubli|vergessen|esquec|dimentic|vergeten|забыл|restablec|r[ée]initialis|zur[üu]cksetz|redefin|reimpost|сброс|recuper|r[ée]cup[ée]r|wiederherstell|восстанов|(?<![\p{L}\p{N}])(reg[ií]str(o|arse|arme|[aá]te|[eé]se|e-se|a|ati|arsi|azione|ieren|iere|ierung|eren|eer|atie|ation)|registo|registar|registe-se)(?![\p{L}\p{N}])|(?<![\p{L}\p{N}\/_.-])registrar(-se|-me)?(?![\p{L}\p{N}\/_.-])|inscri|inscrev|iscriv|inschrijv|cadastr|регистр(?!атур)|crear|cr[ée]er|criar|(?<![\p{L}\p{N}])erstell|anlegen|aanmaken|создать|rejoindre|beitreten|[úu]nete|unirse|unisciti|присоедин|llave de|cl[ée] (de s|d['’]a)|chave de|sleutel|schl[üu]ssel|ключ (доступа|безопасности)|cancelar|annul|abbrechen|отмен|volver|atr[áa]s|retour|zur[üu]ck|voltar|indietro|terug|назад|ayuda|aide|(?<![\p{L}\p{N}])hilfe|ajuda|aiuto|помощь|справк|mostrar?|ocultar|afficher|masquer|(?<![\p{L}\p{N}])anzeigen|verbergen|ausblenden|nascondi|tonen|weergeven|показать|скрыть|recordar|recu[ée]rda|souvenir|rester connect|angemeldet bleiben|(?<![\p{L}\p{N}])merken|lembr|ricorda|onthoud|запомн|m[áa]gic|magique|magisch|un solo uso|usage unique|einmal|uso [úu]nico|monouso|eenmalig|одноразов/u,
    /忘れ|リセット|再設定|再発行|再送|登録|作成|新規|パスキー|別の|キャンセル|戻る|ヘルプ|表示|保持|ワンタイム|で(ログイン|サインイン|続)|lineで|コード.{0,3}(送信|送る|取得)|忘记|忘記|重置|重設|找回|注册|註冊|创建|創建|建立|加入|密钥|金鑰|其他|其它|取消|返回|上一步|帮助|幫助|显示|顯示|隐藏|隱藏|记住|記住|一次性|(获取|獲取|发送|發送|重发|重發|重新).{0,4}[验驗][证證][码碼]|[验驗][证證][码碼].{0,2}登|短信|簡訊|扫码|掃碼|二维码|二維碼|使用|微信|微博|支付[宝寶]|로 (로그인|계속)|카카오|네이버|잊으셨|찾기|재설정|가입|만들기|패스키|다른|취소|뒤로|이전|도움말|표시|숨기기|유지|일회용|다음에|나중|받기|재전송|재발송|(코드|인증번호).{0,3}(전송|보내|요청)/);
  const PAY=any(/\b(pay|payment|book|purchase|place (your |my )?order|buy|check.?out)\b/,
    /(?<![\p{L}\p{N}])(pag(ar|o|os|a|ue|are|amento|amentos)|compr(ar?|e|are)|(realizar|hacer) (el |mi |tu )?pedido|fazer (o |meu )?pedido|reservar|pay(er|ez)|paiement|ach(at|eter|etez)|passer (la |ma |votre )?commande|r[ée]server|caisse(?! (d['’][ée]pargne|des d[ée]p[ôo]ts))|r[ée]gl(er|ez)|zahlen|zahlung\p{L}*|bezahl\p{L}*|kostenpflichtig|kauf(en|abwicklung|abschluss|vorgang)?|kasse|buchen|bestellung (aufgeben|abschicken|absenden)|bestellabschluss|acquist(a|are|o)|cassa(?! (di risparmio|centrale|rurale|depositi))|prenota(re)?|effettua(re)? (l['’])?ordine|beta(al\p{L}*|len|ling\p{L}*)|(aan)?ko(op|pen)|afrekenen|bestelling plaatsen|boeken|kassa|оплат(ить|ите|а|ы|у|е)|заплатить|плат[её]ж(а|у|ом|и)?|купить|покупк[аиу]|оформ(ить|ление) заказа?|забронировать)(?![\p{L}\p{N}])/u,
    /支払|購入|決済|注文(を)?(確定|する)|レジ(に|へ)|予約する|支付(?![宝寶])|付款|购买|購買|结算|結算|结账|結帳|结帐|結賬|下单|下單|预订|預訂|결제|구매|주문하기|예약하기/);
  // phantab: the words that say a paying button signs in too. Only the ones that mean nothing else: "anmelden" is also how German registers for a course ("kostenpflichtig anmelden"), and "acceder al pago" goes to the payment. OUT is the pay words that only open a checkout ("check out", "zur Kasse", "afrekenen", レジへ, 结算): a button that signs in and has no other pay word is marked, and one with any other ("Iniciar sesión y pagar", ログインして購入) is refused.
  const SIGNS=any(/\b(sign.?in|log.?in|log.?on)\b/,
    /(?<![\p{L}\p{N}])(inici(ar|a|e) sesi[oó]n|inici(ar|a|e) sess[ãa]o|(se|me) connecter|connectez-vous|[sm]['’]identifier|identifiez-vous|einloggen|inloggen|accedi|войти|авторизоваться)(?![\p{L}\p{N}])/u,
    /ログイン|サインイン|登录|登入|登錄|登陆|登陸|로그인/);
  const OUT=/\bcheck.?out\b|(?<![\p{L}\p{N}])(kasse|cassa|caisse|kassa|afrekenen)(?![\p{L}\p{N}])|レジ(に|へ)|结算|結算|结账|結帳|结帐|結賬/gu;
  const SIGNUP=any(/sign.?up|register|create.{0,12}account|subscribe|newsletter|forgot|reset|recover/,
    /(?<![\p{L}\p{N}])(?<!(?<!\p{L})(de|del|di|della|der|ihrer|bij) )(reg[ií]str(o|arse|arme|[aá]te|[eé]se|e-se|a|ati|arsi|azione|ieren|iere|ierung|eren|eer|atie|ation)|registo|registar|registe-se)(?![\p{L}\p{N}])|(?<![\p{L}\p{N}\/_.-])registrar(-se|-me)?(?![\p{L}\p{N}\/_.-])|(?<!d['’])inscri|inscrev|iscriv|inschrijv|(?<!(?<!\p{L})(de|do|no) )cadastr(?!ad[oa]s?(?!\p{L}))|(?<!при )регистр(?!атур|ированн)|crear.{0,12}cuenta|cr[ée]er.{0,12}compte|konto.{0,12}(erstell|anleg)|criar.{0,12}conta|crea.{0,12}account|account.{0,12}maken|создать.{0,12}(аккаунт|уч[её]тн)|suscr[ií]b|abonn(er|ez|ier|eer)|abbonati|bolet[íi]n|boletim|nieuwsbrief|infolettre|rundbrief|подпис|рассылк|olvid|oubli|vergessen|esquec|dimentic|vergeten|забыл|restablec|r[ée]initialis|zur[üu]cksetz|redefin|reimpost|сброс|recuper|r[ée]cup[ée]r|wiederherstell|восстанов/u,
    /登録(?!の|済|した|している|され|いただ|時|メール|アドレス|電話)|新規|アカウント.{0,6}作成|(注册|註冊)(?![的时時]|邮箱|郵箱|信箱|手机|手機)|(创建|創建|建立).{0,6}[账帐帳賬]|가입(?!한|하신|하셨|된| ?시(에|(?![가-힣]))| ?이메일)|계정.{0,6}만들|購読|メルマガ|ニュースレター|忘れ|リセット|再設定|再発行|订阅|訂閱|忘记|忘記|重置|重設|找回|구독|뉴스레터|잊으셨|재설정|찾기/);
  const authCode=el=>auto(el).includes('one-time-code')||AUTH_CODE.test(named(el));
  const isCode=el=>authCode(el)||/(^| )code( |$)/.test(named(el));
  const inputs=all('input').filter(shows);
  const passwords=inputs.filter(el=>type(el)==='password'&&!isCode(el));
  const editable=el=>!el.disabled&&!el.readOnly;
  const fresh=el=>auto(el).includes('new-password');
  // phantab: a page can hold a sign-in form beside a sign-up form (Hacker News's /login): take the field that is not a new password first.
  const password=passwords.find(el=>editable(el)&&!fresh(el))||passwords.find(editable)||null;
  // phantab: what says this is no sign-in leaves out only another form that itself asks for a new password; every other password field on the page, one in no form among them, still counts.
  const mine=passwords.filter(el=>!password?.form||el.form===password.form||!el.form||!passwords.some(o=>o.form===el.form&&fresh(o)));
  // A control whose words are elsewhere names them with aria-labelledby, as a screen reader reads it: Amazon's Continue is <input type=submit value="" aria-labelledby=…>.
  const textOf=get(Node.prototype,'textContent'),byId=(r,id)=>(r instanceof Document?Document.prototype:DocumentFragment.prototype).getElementById.call(r,id);
  const labelledBy=el=>{const ids=attr.call(el,'aria-labelledby'),r=rootOf.call(el);if(!ids||!(r instanceof Document||r instanceof ShadowRoot))return '';return ids.split(/\s+/).filter(Boolean).map(id=>{const n=byId(r,id);return n?textOf.call(n):'';}).join(' ').replace(/\s+/g,' ');};
  // phantab: a login page marks the way this browser signed in before with a badge inside that button (Shopify's "Continue with email" / "Last used", 2026-12-25). The badge is no part of what the button does, and with it the form had no clear submit.
  const label=el=>((tagOf.call(el)==='INPUT'?el.value||attr.call(el,'alt'):inner(el))||labelledBy(el)||attr.call(el,'aria-label')||attr.call(el,'title')||'').trim().toLowerCase().replace(/([^\s,])[\s,]*last used$/,'$1').slice(0,80);
  const inside=(box,el)=>{for(let n=el;n;n=hostAbove(n))if(contains.call(box,n))return true;return false;};
  const typed=el=>tagOf.call(el)==='INPUT'?['submit','image'].includes(type(el)):tagOf.call(el)==='BUTTON'&&(!attr.call(el,'type')||type(el)==='submit');
  const clickable=el=>tagOf.call(el)==='INPUT'?['submit','image','button'].includes(type(el)):tagOf.call(el)==='BUTTON'?type(el)!=='reset':tagOf.call(el)==='A'?low(el,'role')==='button'||/^(#|javascript:)/.test(low(el,'href')):true;
  const reads=el=>GO.test(label(el))&&!AWAY.test(label(el));
  const discount=/(^|[^a-z0-9])(discount|promo|promotion|promotional|coupon|voucher)(code)?([^a-z0-9]|$)/i;
  const applies=el=>/^apply\b/.test(label(el))||discount.test(label(el));
  let cachedButtons;
  const buttons=()=>cachedButtons??=all('button,input,[role="button"],a').filter(el=>shows(el)&&clickable(el));
  const controlsFor=(primary,form,candidates,includeApply)=>{
    let pool=form?candidates.filter(el=>formOf(el)===form||inside(form,el)):[];
    // No form, or a form that keeps its button outside it: the nearest box holding a sign-in control, leaving other forms' controls out.
    if(!form||!pool.some(el=>reads(el)||typed(el)))for(let box=primary,depth=0;box&&depth<24;depth++){
      box=parentOf.call(box)||hostAbove(box);if(!box)break;
      const near=candidates.filter(el=>inside(box,el)&&(!form||!formOf(el)||formOf(el)===form));
      if(!form)pool=near;
      if(near.some(reads)||includeApply&&near.some(applies)){pool=near;break;}
    }
    return pool;
  };
  let codes=inputs.filter(el=>['text','tel','number','password'].includes(type(el))&&isCode(el)&&editable(el));
  // phantab: only on the read after a passkey request, leave a shop's discount form out
  // before choosing the verification form. Its Apply button can also say "continue".
  // Ordinary fills still see every code box, and split digits still count together.
  if(codeAlternative&&codes.length){
    // A button in a widget may have no form. Match it in the nearest container, without
    // borrowing another form's Verify button or treating every unowned field as one form.
    const unowned=buttons().filter(el=>!formOf(el));
    codes=codes.filter(el=>{
      const names=[named(el),labelledBy(el),...Array.from(el.labels,inner)];
      if(names.some(n=>discount.test(n)))return false;
      const pool=controlsFor(el,el.form,el.form?buttons():unowned,true);
      return !pool.some(applies)||pool.some(b=>reads(b)&&!applies(b));
    });
  }
  const code=codes[0]||null;
  const hinted=el=>auto(el).includes('username')||auto(el).includes('email')||type(el)==='email'||USER.test(named(el));
  const texts=inputs.filter(el=>['text','email','tel'].includes(type(el))&&editable(el)&&!isCode(el)&&!SEARCH.test(named(el))&&type(el)!=='search'&&(!(password||code)||el.form===(password||code).form));
  const before=password?texts.filter(el=>el.compareDocumentPosition(password)&Node.DOCUMENT_POSITION_FOLLOWING).pop():null;
  const username=texts.find(el=>auto(el).includes('username'))||texts.find(el=>auto(el).includes('email')||type(el)==='email')||texts.find(el=>USER.test(named(el)))||before||null;
  const primary=password||code||username;
  const form=primary?.form||null;
  // phantab: what a page with no field says about passkeys. OFFER and SKIP: a page that offers to set one up (or two-step) and has a control that goes on without it is no wall, but a nag after the sign-in went through (Atlassian's "Security review", 2026-12-10): the agent skips it with browser_act. OTHER: a control that signs in another way than the passkey (Google's "Try another way", GitHub's "Use your authenticator app"), which the agent can take itself (pipeline.rs another_way). English only, as the passkey words are.
  const OFFER=/\b(create|add|set ?up|enable|turn on|register|save) (a |an |your )?(passkey|security key|two.?step|two.?factor|2fa|mfa)\b/i;
  const SKIP=/^(skip|not now|maybe later|later|remind me later|ask me later|no,? thanks|dismiss)\b|\b(continue|proceed|go on) without\b|\bskip (this|it|for now)\b|\b(do|set (it|this) up) (it |this )?later\b/;
  const OTHER=/\b(try|use|choose|pick) (an)?other (way|method|option)\b|\b(sign|log) in (an)?other way\b|\b(other|more) (ways|options|methods) to (sign|log) in\b|^more options$|\buse (your |a |my )?(password|authenticator( app)?|recovery code|backup code|verification code|security code|one.?time code|text message|sms)\b|\benter (your |a )?(password|code)\b|\b(sign|log) in with (a |your )?(password|code)\b|\bauthenticator app\b|\btext me\b/;
  const said=(doc('body')?.innerText||''),pressable=()=>all('button,input,[role="button"],[role="link"],a').filter(el=>shows(el)&&(tagOf.call(el)!=='INPUT'||['submit','button','image'].includes(type(el))));
  const offer=!primary&&OFFER.test(said)&&pressable().some(el=>SKIP.test(label(el)));
  const report={passwordCount:mine.length,password:!!password,code:!!code,username:!!username,newPassword:mine.some(fresh),
    passkey:!primary&&!offer&&/passkey|security key|use your (fingerprint|face)/i.test(said),
    captchaPage:/just a moment|are you (a )?(human|robot)|captcha/i.test(doc('title'))};
  report.otherWay=report.passkey&&pressable().some(el=>OTHER.test(label(el)));
  // A signed-in feed can mention passkeys in an article or a pull request. After navigation,
  // look for an instruction or a control, not just that word in the body.
  const prompt=/^(?:please )?(?:(?:sign|log) in with|use|choose|select|insert|touch|verify with|try|retry) (?:a |your |the )?(?:passkey|security key|fingerprint|face id|touch id)\b/im;
  report.passkeyPrompt=report.passkey&&(report.otherWay||prompt.test(said)||all('button,[role="button"],input[type="button"],input[type="submit"]').some(el=>shows(el)&&/\b(passkey|security key)\b/.test(label(el))));
  // phantab: "with" names another way in ("Continue with Google"), but "with" a field this form asks for ("Continue with email" on an email step, "Sign in with password" beside a password) is the form's own submit when nothing else on it reads as going on. Beside a plain "Continue" it stays another way in (the plain one is pressed), and on a code step it always is.
  const WITH=/\bwith (your |an? )?(e-?mail( address)?|password)$/,mails=!!username&&(type(username)==='email'||auto(username).includes('email')||/e.?mail/.test(named(username)));
  const withOwn=l=>{const m=code?null:WITH.exec(l);return !!m&&(m[2]==='password'?!!password:mails)&&!AWAY.test(l.replace(WITH,''));};
  let control=null,submitByForm=false;
  if(primary){
    const pool=controlsFor(primary,form,buttons(),false);
    const lean=!pool.some(reads),away=el=>AWAY.test(label(el))&&!(lean&&withOwn(label(el)));
    const go=pool.filter(el=>GO.test(label(el))&&!away(el)),submits=pool.filter(typed),goSubmits=go.filter(typed),plain=submits.filter(el=>!away(el));
    const one=list=>new Set(list.map(label)).size===1?list[0]:null;
    // A submit with its own formaction posts somewhere other than the form's sign-in (Craigslist's "E-mail a login link" beside "Log in"), so it never stands in for the form's own submit.
    const own=el=>{const a=attr.call(el,'formaction');return a===null||!a.trim()||!!form&&a===attr.call(form,'action');};
    // phantab: a control that reads as paying. One that names a payment ("Pay now", "Place order") is no sign-in at any setting, whatever else it says ("Log in and pay now", "Sign in to buy"): a saved login is not typed into a form whose button pays, and a press that pays is the owner's to approve. One that reads as a sign-in and whose only pay word is "check out" or its like in another language, OUT (a store's "Sign in and check out" for a returning customer: it opens the checkout and pays nothing), is only marked, and whether sign-in presses it is the guardrails setting's to say (pipeline.rs refusal): at parity the agent can click that button itself, so sign-in goes on and picks its control as for any form.
    const paying=pool.filter(el=>PAY.test(label(el))&&(typed(el)||reads(el)));
    if(paying.length)report.pays=true;
    if(paying.some(el=>{const l=label(el);return !SIGNS.test(l)||PAY.test(l.replace(OUT,' '));}))report.refuse='pay-button';
    else if(goSubmits.length){control=one(goSubmits)||one(goSubmits.filter(own));if(!control)report.wall='no-clear-submit';}
    else if(form&&plain.length){control=plain.length===1?plain[0]:null;if(!control)report.wall='no-clear-submit';}
    else if(go.length){control=one(go);if(!control)report.wall='no-clear-submit';}
    else if(submits.length){if(submits.some(el=>SIGNUP.test(label(el))))report.refuse='sign-up';else report.wall='no-clear-submit';}
    else if(form){if(pool.some(el=>tagOf.call(el)!=='A'&&SIGNUP.test(label(el))))report.refuse='sign-up';else submitByForm=true;}
    else report.wall='no-clear-submit';
    // A username-only step has no password to say what it is, and an email box can be anything.
    if(!password&&!code&&!report.refuse){
      const says=[named(username),low(form,'id'),low(form,'name'),low(form,'action'),control?label(control):'',location.pathname.toLowerCase()].join(' ');
      if(SIGNUP.test(says)||!hinted(username)||(control?!GO.test(label(control)):!report.wall))report.refuse='not-sign-in-step';
    }
    if(codes.length>1&&!password)report.wall='code-boxes';
    // phantab: a bare "code" field with Apply can be a discount form beside a passkey prompt.
    // Only a verification field or a code with a sign-in control offers another way in.
    if(code)report.verificationCode=authCode(code)||!!control&&reads(control);
  }
  if(!password&&passwords.length)report.wall='field-not-editable';
  // phantab: a card field counts only where sign-in types or presses: the forms of the fields it fills and of the control it presses, or this whole frame when one of those is in no form (or there is nothing to fill). A checkout keeps its card form beside a "returning customer" sign-in, and sign-in never touches that one. holds() answers the same for a frame's element: a payment provider's card frame inside the form is that form's card field.
  const card=el=>auto(el).some(t=>t.startsWith('cc-')),cardNamed=el=>CARD.test(named(el));
  const forms=all('form'),home=el=>formOf(el)||forms.find(f=>inside(f,el))||null,touched=[password,code,username,control].filter(Boolean).map(home);
  const whole=!touched.length||touched.includes(null),ours=el=>whole||touched.some(f=>formOf(el)===f||inside(f,el));
  report.cards=all('input,select').some(el=>ours(el)&&card(el))||inputs.some(el=>ours(el)&&cardNamed(el));
  // phantab: cardAny is the same question without the scope: a card field anywhere in this document. It is for the frame above, which asks it about a frame inside the form it fills (pipeline.rs card_frame_inside): there this whole document is that form's card field, however the provider splits it into forms of its own. A document that keeps a receipt-email form beside its card fields reports cards false and cardAny true.
  report.cardAny=all('input,select').some(card)||inputs.some(cardNamed);
  // By getAttribute, since form.action and form.method read an <input name=action> instead of the attribute.
  // phantab: an action it cannot resolve is not null (no action) but a mark the call refuses on.
  const action=()=>{const a=(control?attr.call(control,'formaction'):null)||(form?attr.call(form,'action'):null);if(!a||/^\s*javascript:/i.test(a))return null;try{return new URL(a,baseOf.call(form||document)).href;}catch{return {unresolved:true};}};
  report.href=location.href;report.ancestors=[...location.ancestorOrigins];report.action=action();
  const o={report,password,username,code,control,form,submitByForm,action,stoppedGet:false,filled:[]};
  o.state=()=>({connected:!!primary?.isConnected,shown:!!primary&&shows(primary),codeBeside:all('input').some(el=>shows(el)&&isCode(el)),passwordBeside:all('input').some(el=>shows(el)&&type(el)==='password'&&!isCode(el)),stoppedGet:o.stoppedGet});
  o.holds=el=>ours(el);
  return o;
}