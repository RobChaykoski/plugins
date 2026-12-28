/*
 * Copyright (C) 2026 RobChaykoski
 * SWOCTS NGFW dashboard widget — free/open-source community edition.
 */

export default class SwoctsNgfw extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 30;
    }

    _esc(value) {
        return String(value ?? '').replace(/[&<>"']/g, (c) => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        })[c]);
    }

    getMarkup() {
        return $(`<div id="swocts-ngfw-widget" style="padding:10px 12px;font-size:0.9rem;line-height:1.4;"></div>`);
    }

    async onMarkupRendered() {
        await this.refreshWidget();
    }

    async onWidgetTick() {
        await this.refreshWidget();
    }

    async refreshWidget() {
        const box = $('#swocts-ngfw-widget');
        if (!box.length) {
            return;
        }
        try {
            const data = await this.ajaxCall('/api/swoctsngfw/status/status');
            const m = data.manifest || {};
            const enabled = data.service_enabled ? 'Enabled' : 'Disabled';
            const mode = data.mode || m.policy_mode || 'alert';
            const badgeColor = mode === 'block' ? '#f97316' : '#38bdf8';
            const card = (label, value) => `
                <div style="background:rgba(148,163,184,0.12);border:1px solid rgba(148,163,184,0.22);border-radius:8px;padding:8px 10px;">
                    <div style="font-size:0.7rem;letter-spacing:0.06em;text-transform:uppercase;opacity:0.7;">${this._esc(label)}</div>
                    <div style="font-size:1.05rem;font-weight:600;margin-top:2px;">${this._esc(value)}</div>
                </div>`;
            const html = `
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">
                    <strong>${this._esc(this.translations.title || 'SWOCTS NGFW')}</strong>
                    <span style="font-size:0.72rem;padding:2px 8px;border-radius:999px;background:${badgeColor};color:#0b1020;font-weight:700;">${this._esc(mode.toUpperCase())}</span>
                </div>
                <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;">
                    ${card(this.translations.policy || 'Policy', enabled + ' · ' + (m.rule_count ?? 0) + ' rules')}
                    ${card(this.translations.blocks || 'Blocked domains', m.blocked_domains ?? 0)}
                    ${card(this.translations.rules || 'Generated rules', m.suricata_rules ? ((m.suricata_rules.alert ?? 0) + ' alert / ' + (m.suricata_rules.drop ?? 0) + ' drop') : 'not compiled')}
                    ${card(this.translations.staging || 'Staged apply', data.apply_enabled ? 'ready' : 'disabled')}
                </div>
                <div style="margin-top:8px;opacity:0.7;font-size:0.75rem;">
                    ${data.compiled ? 'Compiled: ' + this._esc(m.generated_at || '') : 'No compiled artifacts yet'}
                    ${data.approval_pending ? ' · approval pending' : ''}
                </div>`;
            box.html(html);
        } catch (e) {
            box.html(`<div style="opacity:0.75;">SWOCTS NGFW status unavailable.</div>`);
        }
    }
}
