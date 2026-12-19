const { chromium } = require("playwright");
const assert = require("node:assert/strict");

(async () => {
  const origin = process.env.PANEL_TEST_ORIGIN;
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch({headless:true,executablePath:process.env.PANEL_TEST_BROWSER});
  try {
    const page = await browser.newPage({viewport:{width:1280,height:900}});
    page.setDefaultTimeout(6000);
    const errors=[];
    page.on("pageerror",e=>errors.push(e.message));
    await page.route("**/*",route=>route.request().url().startsWith(origin+"/")?route.continue():route.abort());
    const button = name=>page.getByRole("button",{name,exact:true});
    await page.goto(origin);
    await page.locator('input[type="password"]').fill(process.env.PANEL_TEST_TOKEN);
    await button("登录").click();
    await button("存储与告警").click();
    await button("立即巡检预览").click();
    await page.getByText("已完成一次巡检",{exact:false}).waitFor();
    await page.getByText("未启用拉取",{exact:false}).waitFor();
    assert.equal(await page.evaluate(()=>localStorage.length + sessionStorage.length),0);
    await page.locator("fieldset select").selectOption("apply");
    const prompts = [];
    const cancel = async d=>{
      prompts.push(d.type());
      if (d.type()==="confirm") await d.accept();
      else await d.dismiss();
    };
    page.on("dialog",cancel);
    await button("保存策略").click();
    page.off("dialog",cancel);
    assert.deepEqual(prompts,["confirm","prompt"]);
    assert.equal(await page.locator(".kpi strong").nth(2).innerText(),"仅预览");
    await page.locator("fieldset select").selectOption("off");
    page.once("dialog",d=>d.accept());
    await button("保存策略").click();
    await page.getByText("已保存定时策略。").waitFor();
    await button("刷新").click();
    await page.getByText("下次 已暂停").waitFor();
    for (const width of [1280,390]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    }
    await button("退出").click();
    await button("登录").waitFor();
    assert.deepEqual(errors,[]);
    console.log("Admin browser smoke passed on loopback.");
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
