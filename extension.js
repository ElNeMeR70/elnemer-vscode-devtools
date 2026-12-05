"use strict";
const vscode = require("vscode");
const core = require("./core");

async function showOutputDoc(content, lang = "typescript") {
  const doc = await vscode.workspace.openTextDocument({ content, language: lang });
  await vscode.window.showTextDocument(doc, { preview: false, viewColumn: vscode.ViewColumn.Beside });
}

function getSelectedOrFullText(editor) {
  if (!editor) return "";
  const sel = editor.selection;
  return !sel.isEmpty ? editor.document.getText(sel) : editor.document.getText();
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("elnemer.jsonToTypes", async () => {
      const txt = getSelectedOrFullText(vscode.window.activeTextEditor);
      if (!txt.trim()) return vscode.window.showWarningMessage("Select or open a JSON document first.");
      try { await showOutputDoc(core.jsonToTypes(txt), "typescript"); }
      catch (e) { vscode.window.showErrorMessage(`JSON Parse Error: ${e.message}`); }
    }),
    vscode.commands.registerCommand("elnemer.decodeJwt", async () => {
      const txt = getSelectedOrFullText(vscode.window.activeTextEditor);
      try { await showOutputDoc(JSON.stringify(core.decodeJwtOffline(txt), null, 2), "json"); }
      catch (e) { vscode.window.showErrorMessage(e.message); }
    }),
    vscode.commands.registerCommand("elnemer.insertUuidV7", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      await editor.edit(eb => eb.replace(editor.selection, core.makeUuidV7()));
    }),
    vscode.commands.registerCommand("elnemer.sha256Selection", async () => {
      const txt = getSelectedOrFullText(vscode.window.activeTextEditor);
      await showOutputDoc(JSON.stringify(core.sha256AndB64(txt), null, 2), "json");
    }),
    vscode.commands.registerCommand("elnemer.sqlIndexAdvisor", async () => {
      const txt = getSelectedOrFullText(vscode.window.activeTextEditor);
      await showOutputDoc(JSON.stringify(core.adviseSql(txt), null, 2), "json");
    }),
    vscode.commands.registerCommand("elnemer.auditDotEnv", async () => {
      const txt = getSelectedOrFullText(vscode.window.activeTextEditor);
      const res = core.auditEnvText(txt);
      await showOutputDoc(`# Exposed Secret Keys (${res.sensitiveKeys.length}): ${res.sensitiveKeys.join(", ")}\n\n${res.exampleEnv}`, "ini");
    }),
    vscode.commands.registerCommand("elnemer.openWebStudio", () => {
      vscode.env.openExternal(vscode.Uri.parse("https://tools.elnemer-ai.com/dev/"));
    })
  );
}

function deactivate() {}
module.exports = { activate, deactivate };
