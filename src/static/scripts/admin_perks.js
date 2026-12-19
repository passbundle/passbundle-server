"use strict";
/* global _post:readable, BASE_URL:readable */

// Keykeeper: the owner's page for perks, perk codes, referral trees, and the
// month's referral report (DESIGN.md, "Perks, referral codes and the price
// lock"). Everything shown is put in with textContent, never as HTML.

function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) {
        node.textContent = String(text);
    }
    if (className) {
        node.className = className;
    }
    return node;
}

function dollars(cents) {
    return `$${(cents / 100).toFixed(2)}`;
}

function whoQuery(kind, who) {
    const name = kind === "email" ? "email" : kind;
    return `${name}=${encodeURIComponent(who.trim())}`;
}

async function getJson(url) {
    const resp = await fetch(url, { mode: "same-origin", credentials: "same-origin" });
    const text = await resp.text();
    let body = null;
    try {
        body = text ? JSON.parse(text) : null;
    } catch {
        body = null;
    }
    if (!resp.ok) {
        const message = body && body.errorModel && body.errorModel.message ? body.errorModel.message : `${resp.status}`;
        throw new Error(message);
    }
    return body;
}

function makeCode(event) {
    event.preventDefault();
    const body = {
        code: document.getElementById("code-text").value.trim(),
        perk: document.getElementById("code-perk").value,
        useLimit: Number(document.getElementById("code-limit").value),
        note: document.getElementById("code-note").value || null,
    };
    _post(`${BASE_URL}/admin/perks/codes`, "Code made", "Error making the code", JSON.stringify(body));
}

function switchCode(event) {
    event.preventDefault();
    const code = event.target.parentNode.dataset.vwPerkCode;
    const on = event.target.getAttribute("vw-perk-code-switch") === "true";
    _post(`${BASE_URL}/admin/perks/codes/${encodeURIComponent(code)}/switch`,
        on ? "Code switched on" : "Code switched off",
        "Error switching the code",
        JSON.stringify({ on })
    );
}

function grantPerk(event) {
    event.preventDefault();
    const kind = document.getElementById("grant-kind").value;
    const who = document.getElementById("grant-who").value.trim();
    const ends = document.getElementById("grant-ends").value;
    const body = {
        perk: document.getElementById("grant-perk").value,
        endsAt: ends ? `${ends}T00:00:00Z` : null,
        note: document.getElementById("grant-note").value || null,
    };
    body[kind] = who;
    _post(`${BASE_URL}/admin/perks/grant`, "Perk given", "Error giving the perk", JSON.stringify(body));
}

function removePerk(event) {
    event.preventDefault();
    const id = event.target.parentNode.dataset.vwPerkId;
    const who = event.target.parentNode.dataset.vwPerkWho;
    if (!confirm(`Remove this perk from ${who}? Their plan goes back to what it would otherwise be, with the usual notices and grace.`)) {
        return;
    }
    _post(`${BASE_URL}/admin/perks/${encodeURIComponent(id)}/remove`, "Perk removed", "Error removing the perk");
}

function setShare(event) {
    event.preventDefault();
    const sharePercent = Number(document.getElementById("share-percent").value);
    _post(`${BASE_URL}/admin/perks/referral-share`, "Share changed for new referrals", "Error changing the share",
        JSON.stringify({ sharePercent }));
}

function treeList(people) {
    const list = el("ul");
    for (const person of people) {
        const item = el("li", `${person.who}, since ${person.since.slice(0, 10)}, with code ${person.code}, at ${person.sharePercent}%`);
        if (person.brought.length > 0) {
            item.appendChild(treeList(person.brought));
        }
        list.appendChild(item);
    }
    return list;
}

async function showTree(event) {
    event.preventDefault();
    const out = document.getElementById("tree");
    out.replaceChildren();
    const kind = document.getElementById("tree-kind").value;
    const who = document.getElementById("tree-who").value;
    try {
        const tree = await getJson(`${BASE_URL}/admin/perks/tree?${whoQuery(kind, who)}`);
        out.appendChild(el("p", `${tree.who} brought in ${tree.brought.length}.`, "mb-1"));
        out.appendChild(treeList(tree.brought));
    } catch (e) {
        out.appendChild(el("p", e.message, "text-danger"));
    }
}

async function showReport(event) {
    if (event) {
        event.preventDefault();
    }
    const out = document.getElementById("report");
    out.replaceChildren();
    const month = document.getElementById("report-month").value;
    document.getElementById("report-csv").href = `${BASE_URL}/admin/perks/report/${encodeURIComponent(month)}/csv`;
    try {
        const report = await getJson(`${BASE_URL}/admin/perks/report/${encodeURIComponent(month)}`);
        if (report.referrers.length === 0) {
            out.appendChild(el("p", "Nobody's customers paid anything that counts this month."));
            return;
        }
        for (const referrer of report.referrers) {
            out.appendChild(el("h6", referrer.referrer, "mt-3"));
            const table = el("table", null, "table table-sm table-striped");
            const head = el("tr");
            for (const title of ["Customer", "What", "Paid on", "Paid", "Share", "Owed", "Counts from"]) {
                head.appendChild(el("th", title));
            }
            table.appendChild(el("thead")).appendChild(head);
            const body = el("tbody");
            for (const payment of referrer.payments) {
                const row = el("tr");
                for (const cell of [payment.customer, payment.what, payment.paidOn.slice(0, 10), dollars(payment.amountCents),
                    `${payment.sharePercent}%`, dollars(payment.shareCents), payment.countsFrom.slice(0, 10)]) {
                    row.appendChild(el("td", cell));
                }
                body.appendChild(row);
            }
            table.appendChild(body);
            out.appendChild(table);
            out.appendChild(el("p", `Counted this month: ${dollars(referrer.countedCents)}. Carried from earlier months: ${dollars(referrer.carriedInCents)}.`, "mb-1"));
            out.appendChild(referrer.owedCents > 0
                ? el("p", `Owed this month: ${dollars(referrer.owedCents)}`, "fw-bold")
                : el("p", `Rolls into next month: ${dollars(referrer.rollsOverCents)}`, "text-body-secondary"));
        }
    } catch (e) {
        out.appendChild(el("p", e.message, "text-danger"));
    }
}

document.addEventListener("DOMContentLoaded", (/*event*/) => {
    document.getElementById("code-form").addEventListener("submit", makeCode);
    document.getElementById("grant-form").addEventListener("submit", grantPerk);
    document.getElementById("share-form").addEventListener("submit", setShare);
    document.getElementById("tree-form").addEventListener("submit", showTree);
    document.getElementById("report-form").addEventListener("submit", showReport);
    document.querySelectorAll("button[vw-perk-code-switch]").forEach(btn => {
        btn.addEventListener("click", switchCode);
    });
    document.querySelectorAll("button[vw-perk-remove]").forEach(btn => {
        btn.addEventListener("click", removePerk);
    });
    showReport();
});
