// Loaded with Open WebUI's pinned ModelItem component. Only static SVGs enter
// image URLs. Catalog strings, including endpoint names, are always plain text.
const tsunagiBrands = {
    // Lobe Icons 1.107.0, MIT. See the license below.
    claude: '<svg height="1em" style="flex:none;line-height:1" viewBox="0 0 24 24" width="1em" xmlns="http://www.w3.org/2000/svg"><title>Claude</title><path d="M4.709 15.955l4.72-2.647.08-.23-.08-.128H9.2l-.79-.048-2.698-.073-2.339-.097-2.266-.122-.571-.121L0 11.784l.055-.352.48-.321.686.06 1.52.103 2.278.158 1.652.097 2.449.255h.389l.055-.157-.134-.098-.103-.097-2.358-1.596-2.552-1.688-1.336-.972-.724-.491-.364-.462-.158-1.008.656-.722.881.06.225.061.893.686 1.908 1.476 2.491 1.833.365.304.145-.103.019-.073-.164-.274-1.355-2.446-1.446-2.49-.644-1.032-.17-.619a2.97 2.97 0 01-.104-.729L6.283.134 6.696 0l.996.134.42.364.62 1.414 1.002 2.229 1.555 3.03.456.898.243.832.091.255h.158V9.01l.128-1.706.237-2.095.23-2.695.08-.76.376-.91.747-.492.584.28.48.685-.067.444-.286 1.851-.559 2.903-.364 1.942h.212l.243-.242.985-1.306 1.652-2.064.73-.82.85-.904.547-.431h1.033l.76 1.129-.34 1.166-1.064 1.347-.881 1.142-1.264 1.7-.79 1.36.073.11.188-.02 2.856-.606 1.543-.28 1.841-.315.833.388.091.395-.328.807-1.969.486-2.309.462-3.439.813-.042.03.049.061 1.549.146.662.036h1.622l3.02.225.79.522.474.638-.079.485-1.215.62-1.64-.389-3.829-.91-1.312-.329h-.182v.11l1.093 1.068 2.006 1.81 2.509 2.33.127.578-.322.455-.34-.049-2.205-1.657-.851-.747-1.926-1.62h-.128v.17l.444.649 2.345 3.521.122 1.08-.17.353-.608.213-.668-.122-1.374-1.925-1.415-2.167-1.143-1.943-.14.08-.674 7.254-.316.37-.729.28-.607-.461-.322-.747.322-1.476.389-1.924.315-1.53.286-1.9.17-.632-.012-.042-.14.018-1.434 1.967-2.18 2.945-1.726 1.845-.414.164-.717-.37.067-.662.401-.589 2.388-3.036 1.44-1.882.93-1.086-.006-.158h-.055L4.132 18.56l-1.13.146-.487-.456.061-.746.231-.243 1.908-1.312-.006.006z" fill="#D97757" fill-rule="nonzero"></path></svg>',
    codex: '<svg height="1em" style="flex:none;line-height:1" viewBox="0 0 24 24" width="1em" xmlns="http://www.w3.org/2000/svg"><title>Codex</title><path d="M19.503 0H4.496A4.496 4.496 0 000 4.496v15.007A4.496 4.496 0 004.496 24h15.007A4.496 4.496 0 0024 19.503V4.496A4.496 4.496 0 0019.503 0z" fill="#fff"></path><path d="M9.064 3.344a4.578 4.578 0 012.285-.312c1 .115 1.891.54 2.673 1.275.01.01.024.017.037.021a.09.09 0 00.043 0 4.55 4.55 0 013.046.275l.047.022.116.057a4.581 4.581 0 012.188 2.399c.209.51.313 1.041.315 1.595a4.24 4.24 0 01-.134 1.223.123.123 0 00.03.115c.594.607.988 1.33 1.183 2.17.289 1.425-.007 2.71-.887 3.854l-.136.166a4.548 4.548 0 01-2.201 1.388.123.123 0 00-.081.076c-.191.551-.383 1.023-.74 1.494-.9 1.187-2.222 1.846-3.711 1.838-1.187-.006-2.239-.44-3.157-1.302a.107.107 0 00-.105-.024c-.388.125-.78.143-1.204.138a4.441 4.441 0 01-1.945-.466 4.544 4.544 0 01-1.61-1.335c-.152-.202-.303-.392-.414-.617a5.81 5.81 0 01-.37-.961 4.582 4.582 0 01-.014-2.298.124.124 0 00.006-.056.085.085 0 00-.027-.048 4.467 4.467 0 01-1.034-1.651 3.896 3.896 0 01-.251-1.192 5.189 5.189 0 01.141-1.6c.337-1.112.982-1.985 1.933-2.618.212-.141.413-.251.601-.33.215-.089.43-.164.646-.227a.098.098 0 00.065-.066 4.51 4.51 0 01.829-1.615 4.535 4.535 0 011.837-1.388zm3.482 10.565a.637.637 0 000 1.272h3.636a.637.637 0 100-1.272h-3.636zM8.462 9.23a.637.637 0 00-1.106.631l1.272 2.224-1.266 2.136a.636.636 0 101.095.649l1.454-2.455a.636.636 0 00.005-.64L8.462 9.23z" fill="url(#lobe-icons-codex-_R_0_)"></path><defs><linearGradient gradientUnits="userSpaceOnUse" id="lobe-icons-codex-_R_0_" x1="12" x2="12" y1="3" y2="21"><stop stop-color="#B1A7FF"></stop><stop offset=".5" stop-color="#7A9DFF"></stop><stop offset="1" stop-color="#3941FF"></stop></linearGradient></defs></svg>',
};
const tsunagiProviders = {
    claude: 'Claude Code',
    codex: 'Codex CLI',
    http: 'HTTP API',
    cli: 'CLI',
};
const tsunagiGlyphs = {
    http: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 7.5h1m-1 10h1"/>',
    cli: '<rect x="2" y="4" width="20" height="16" rx="3"/><path d="m6 9 3 3-3 3m6 0h5"/>',
    local: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M12 17v4m-5 0h10"/>',
    remote: '<rect x="8" y="2" width="8" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/>',
    Ready: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
    Error: '<path d="m12 3 10 18H2zM12 9v5m0 3v.1"/>',
    Offline: '<circle cx="12" cy="12" r="9"/><path d="m6 18 12-12"/>',
    Untested: '<circle cx="12" cy="12" r="7" stroke-dasharray="3 3"/>',
};

const TSUNAGI_MODEL_HEIGHT = 44;
const tsunagiPickerStyle = document.createElement('style');
tsunagiPickerStyle.textContent = `
    #model-selector-list [role="option"] { height: ${TSUNAGI_MODEL_HEIGHT}px; }
    #model-selector-list .tsunagi-model-label { flex: 1 1 0%; min-width: 0; }
    #model-selector-list .tsunagi-model-label > * { width: 100%; min-width: 0; }
`;
document.head.append(tsunagiPickerStyle);

function tsunagiMetadata(model) {
    return model?.tsunagi ?? model?.openai?.tsunagi;
}

function tsunagiSearchNames(model, label) {
    const meta = tsunagiMetadata(model);
    return meta?.provider ? [label, meta.name, meta.host, meta.endpoint, tsunagiProviders[meta.provider]] : label;
}

function tsunagiGlyph(key, color = 'currentColor') {
    return '<svg xmlns="http://www.w3.org/2000/svg" width="1em" height="1em" viewBox="0 0 24 24" fill="none" stroke="' +
        color + '" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
        tsunagiGlyphs[key] + '</svg>';
}

function tsunagiProviderImage(model) {
    const key = tsunagiMetadata(model)?.provider;
    if (!Object.hasOwn(tsunagiProviders, key)) return null;
    const svg = tsunagiBrands[key] ?? tsunagiGlyph(key, '#8099b1');
    return 'data:image/svg+xml,' + encodeURIComponent(svg);
}

function tsunagiStatus(meta) {
    if (meta.online === false) return 'Offline';
    return ['Ready', 'Error'].includes(meta.status) ? meta.status : 'Untested';
}

function tsunagiDetails(item) {
    const meta = tsunagiMetadata(item.model);
    if (!meta?.provider) return item.label + ' (' + item.value + ')';
    const place = meta.local ? 'This device' : 'Remote device';
    return [meta.name, tsunagiProviders[meta.provider], meta.endpoint, place + ' · ' + meta.host,
            tsunagiStatus(meta)].join(' — ');
}

function tsunagiModelRow(root, item) {
    const meta = tsunagiMetadata(item.model);
    if (!meta?.provider) {
        root.textContent = item.label;
        return;
    }
    const span = (cls, text) => {
        const node = document.createElement('span');
        node.className = cls;
        if (text) node.textContent = text;
        return node;
    };
    const title = meta.name === 'auto' ? meta.endpoint : meta.name.split('/').pop() || meta.name;
    const name = span('truncate font-medium', title);
    const location = span('flex shrink-0 items-center');
    location.innerHTML = tsunagiGlyph(meta.local ? 'local' : 'remote');
    location.title = meta.local ? 'Served on this device' : 'Served on a remote device';
    const host = meta.name === 'auto' || meta.host === meta.endpoint
        ? meta.host : [meta.host, meta.endpoint].filter(Boolean).join(' · ');
    const secondary = span('flex min-w-0 items-center gap-1 text-xs opacity-70');
    secondary.append(location, span('truncate', host));
    const label = span('flex min-w-0 flex-1 flex-col items-start');
    label.append(name, secondary);
    name.style.maxWidth = '100%';

    const status = tsunagiStatus(meta);
    const mark = span('flex shrink-0 items-center');
    mark.innerHTML = tsunagiGlyph(status);
    mark.title = status === 'Untested' ? 'Model has not been tested' : status;
    mark.style.color = {Ready: '#4d9f72', Error: '#cf655b', Offline: '#82868e', Untested: '#9299a1'}[status];
    root.className = 'flex w-full min-w-0 items-center gap-2';
    root.replaceChildren(label, mark);
    root.setAttribute('aria-label', tsunagiDetails(item));
}


/*
 * Claude and Codex artwork from @lobehub/icons-static-svg 1.107.0.
 * MIT License
 * Copyright (c) 2023 LobeHub
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
