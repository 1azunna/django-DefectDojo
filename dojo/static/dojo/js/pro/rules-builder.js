/*
 * Triage Engine rule builder, form mode.
 *
 * Reads #rule-builder-data (json_script): { rule, graph, linear, catalogue: {node_types, vocabularies,
 * categories, unavailable}, options: {assets, users, endpoints}, trace, last_run, can_save, can_run,
 * preview: {default, max}, urls: {save, preview, validate, run, runs, list} }.
 *
 * A rule is edited as one chain (trigger, then steps; each continues on its first output, "true" for If / Filter and
 * "found" for Find Findings by a Value) and is
 * serialised to Pro's graph JSON: {nodes: [{id, type, name, config, position}], edges: [{id, source,
 * target, sourceHandle}]}. The server validates everything again on save. DOM is built with textContent only.
 */
(function () {
    'use strict';

    var root = document.querySelector('[data-rules-builder]');
    var dataEl = document.getElementById('rule-builder-data');
    if (!root || !dataEl) { return; }
    var data = JSON.parse(dataEl.textContent);
    var catalogue = data.catalogue;
    var types = {};
    catalogue.node_types.forEach(function (t) { types[t.type] = t; });
    var vocab = catalogue.vocabularies;
    var fields = {};
    vocab.finding_fields.forEach(function (f) { fields[f.value] = f; });
    var operatorLabels = {};
    vocab.operators.forEach(function (o) { operatorLabels[o.value] = o.label; });
    var noValueOps = vocab.no_value_operators, listValueOps = vocab.list_value_operators, dayOps = vocab.day_operators;
    var CAT_ICON = { Triggers: 'fa-bolt', Logic: 'fa-code-branch', Findings: 'fa-bug', Assets: 'fa-cube', Egress: 'fa-paper-plane' };

    var readOnly = !data.can_save || !data.linear;
    var state = {
        name: data.rule ? data.rule.name : '',
        description: data.rule ? data.rule.description : '',
        enabled: data.rule ? data.rule.enabled : false,
        mode: data.rule ? data.rule.mode : 'simulate',
        steps: orderedSteps(data.graph),
        selected: null,
        trace: data.trace || {},
        traceLabel: data.last_run ? data.last_run : null
    };
    var savedSnapshot = snapshot();

    var els = {
        name: root.querySelector('[data-rule-field="name"]'),
        description: root.querySelector('[data-rule-field="description"]'),
        enabled: root.querySelector('[data-rule-field="enabled"]'),
        mode: root.querySelector('[data-rule-mode]'),
        palette: root.querySelector('[data-rule-palette]'),
        canvas: root.querySelector('[data-rule-canvas]'),
        inspector: root.querySelector('[data-rule-inspector]'),
        errors: root.querySelector('[data-rule-errors]'),
        errorList: root.querySelector('[data-rule-error-list]'),
        readonly: root.querySelector('[data-rule-readonly]'),
        readonlyText: root.querySelector('[data-rule-readonly-text]'),
        saveLabel: root.querySelector('[data-rule-save-label]'),
        limit: root.querySelector('[data-rule-preview-limit]')
    };

    /* ------------------------------------------------------------------ helpers */

    function el(tag, attrs, children) {
        var node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (key) {
            var value = attrs[key];
            if (value === null || value === undefined || value === false) { return; }
            if (key === 'text') { node.textContent = value; }
            else if (key === 'className') { node.className = value; }
            else if (key.slice(0, 2) === 'on') { node.addEventListener(key.slice(2), value); }
            else { node.setAttribute(key, value === true ? '' : value); }
        });
        (children || []).forEach(function (child) {
            if (child === null || child === undefined) { return; }
            node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
        });
        return node;
    }

    function catClass(category) { return 'pro-rules-cat-' + String(category || '').toLowerCase(); }
    function clone(value) { return JSON.parse(JSON.stringify(value)); }

    function orderedSteps(graph) {
        var nodes = (graph && graph.nodes) || [];
        var edges = (graph && graph.edges) || [];
        if (!nodes.length) { return []; }
        var byId = {};
        nodes.forEach(function (n) { byId[n.id] = n; });
        var trigger = nodes.filter(function (n) { return types[n.type] && types[n.type].category === 'Triggers'; })[0];
        if (!trigger || !data.linear) { return nodes.map(clone); }
        var order = [trigger], current = trigger, guard = 0;
        while (guard++ < 100) {
            var handle = firstOutput(current.type);
            var next = edges.filter(function (e) { return e.source === current.id && e.sourceHandle === handle; })[0];
            if (!next || !byId[next.target]) { break; }
            current = byId[next.target];
            order.push(current);
        }
        return order.map(clone);
    }

    // Form mode continues a chain on each node's first output (true for If, found for Find Findings by a Value).
    function firstOutput(type) {
        return (types[type] && types[type].outputs && types[type].outputs[0]) || 'out';
    }

    // webhook.fields.<name> condition paths, from the Fields of an On an Inbound Webhook trigger.
    function webhookFields() {
        var trigger = state.steps[0];
        if (!trigger || trigger.type !== 'trigger.webhook') { return []; }
        return ((trigger.config && trigger.config.fields) || []).filter(function (row) { return row && row.name; }).map(function (row) {
            return { value: 'webhook.fields.' + row.name, label: row.name, type: 'string', group: 'webhook',
                     operators: fields['finding.title'].operators, choices: [] };
        });
    }

    function nextId() {
        var max = 0;
        state.steps.forEach(function (s) {
            var m = /^n(\d+)$/.exec(s.id);
            if (m) { max = Math.max(max, parseInt(m[1], 10)); }
        });
        return 'n' + (max + 1);
    }

    function defaults(type) {
        var config = {};
        types[type].config_schema.forEach(function (f) { config[f.key] = clone(f.default === undefined ? null : f.default); });
        return config;
    }

    function serialise() {
        var nodes = state.steps.map(function (s, i) {
            return { id: s.id, type: s.type, name: s.name || '', config: s.config, position: { x: 0, y: i * 140 } };
        });
        var edges = [];
        for (var i = 1; i < nodes.length; i++) {
            var handle = firstOutput(nodes[i - 1].type);
            edges.push({ id: 'e' + nodes[i - 1].id + '-' + nodes[i].id + '-' + handle, source: nodes[i - 1].id, target: nodes[i].id, sourceHandle: handle });
        }
        return { nodes: nodes, edges: edges };
    }

    function payload() {
        return { name: state.name, description: state.description, enabled: state.enabled, mode: state.mode,
                 graph: data.linear ? serialise() : data.graph };
    }

    function snapshot() { return JSON.stringify(payload()); }
    function dirty() { return snapshot() !== savedSnapshot; }

    function refreshSave() {
        if (!els.saveLabel) { return; }
        var isDirty = dirty() || !data.rule;
        els.saveLabel.textContent = isDirty ? 'Save' : 'Saved';
        els.saveLabel.parentNode.disabled = !isDirty;
    }

    function showErrors(errors) {
        els.errorList.textContent = '';
        (errors || []).forEach(function (message) { els.errorList.appendChild(el('li', { text: message })); });
        els.errors.hidden = !(errors && errors.length);
    }

    function toast(text, kind) {
        if (window.DDPro && DDPro.toast) { DDPro.toast(text, kind || 'info'); }
    }

    /* ------------------------------------------------------------------ header controls */

    els.name.value = state.name;
    els.description.value = state.description;
    els.enabled.checked = state.enabled;
    [els.name, els.description].forEach(function (input) {
        input.readOnly = readOnly;
        input.addEventListener('input', function () {
            state[input.getAttribute('data-rule-field')] = input.value;
            refreshSave();
        });
    });
    els.enabled.disabled = readOnly;
    els.enabled.addEventListener('change', function () { state.enabled = els.enabled.checked; refreshSave(); });
    function renderMode() {
        els.mode.querySelectorAll('[data-mode]').forEach(function (button) {
            var active = button.getAttribute('data-mode') === state.mode;
            button.classList.toggle('is-active', active);
            button.setAttribute('aria-checked', active ? 'true' : 'false');
            button.disabled = readOnly;
        });
    }
    els.mode.addEventListener('click', function (event) {
        var button = event.target.closest('[data-mode]');
        if (!button || readOnly) { return; }
        state.mode = button.getAttribute('data-mode');
        renderMode();
        refreshSave();
    });
    if (readOnly) {
        els.readonly.hidden = false;
        els.readonlyText.textContent = !data.linear
            ? 'This rule has branches that the form builder cannot edit. It still runs as saved; Preview and Validate work on the saved graph.'
            : 'You can view this rule but not change it: editing rules needs the rule edit permission.';
    }

    /* ------------------------------------------------------------------ palette */

    function renderPalette() {
        els.palette.textContent = '';
        catalogue.categories.forEach(function (category) {
            var items = catalogue.node_types.filter(function (t) { return t.category === category; });
            if (!items.length) { return; }
            var group = el('div', { className: catClass(category) }, [
                el('p', { className: 'pro-rules-palette__group' }, [el('i', { className: 'fa-solid ' + (CAT_ICON[category] || 'fa-circle'), 'aria-hidden': 'true' }), category])
            ]);
            items.forEach(function (t) {
                var reason = catalogue.unavailable[t.type];
                group.appendChild(el('button', {
                    type: 'button', className: 'pro-rules-palette__item', text: t.label, title: reason || t.description,
                    disabled: readOnly || !!reason, 'data-node-type': t.type,
                    onclick: function () { addStep(t.type); }
                }));
            });
            els.palette.appendChild(group);
        });
    }

    function addStep(type) {
        var meta = types[type];
        var step = { id: nextId(), type: type, name: '', config: defaults(type) };
        if (meta.category === 'Triggers') {
            if (state.steps.length && types[state.steps[0].type].category === 'Triggers') {
                step.id = state.steps[0].id;
                state.steps[0] = step;
            } else {
                state.steps.unshift(step);
            }
            state.selected = 0;
        } else {
            var at = state.selected === null ? state.steps.length : state.selected + 1;
            if (!state.steps.length || types[state.steps[0].type].category !== 'Triggers') { at = Math.max(at, 0); }
            state.steps.splice(at, 0, step);
            state.selected = at;
        }
        render();
    }

    /* ------------------------------------------------------------------ canvas */

    function statsText(step) {
        var t = state.trace[step.id];
        if (!t) { return null; }
        var parts = [];
        if (types[step.type] && types[step.type].category !== 'Triggers') { parts.push(t.input_count + ' in'); }
        Object.keys(t.output_counts || {}).forEach(function (handle) {
            parts.push(handle === 'out' ? t.output_counts[handle] + ' out' : handle + ' ' + t.output_counts[handle]);
        });
        Object.keys(t.summary || {}).forEach(function (key) {
            if (t.summary[key]) { parts.push(key.replace(/_/g, ' ') + ' ' + t.summary[key]); }
        });
        return parts.join(', ');
    }

    function renderCanvas() {
        els.canvas.textContent = '';
        if (state.traceLabel) {
            els.canvas.appendChild(el('div', { className: 'pro-rules-run-chip', role: 'status' }, [
                el('strong', { text: state.traceLabel.id ? 'Run #' + state.traceLabel.id : 'Preview' }),
                el('span', { className: 'dd-tag dd-tag--sm ' + (state.traceLabel.status_code === 'E' ? 'dd-tag--danger' : 'dd-tag--ok'), text: state.traceLabel.status }),
                el('span', { className: 'pro-rules-mono', text: state.traceLabel.trigger || '' }),
                el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm dd-btn--icon', 'aria-label': 'Hide run counts',
                    onclick: function () { state.trace = {}; state.traceLabel = null; renderCanvas(); } }, [el('i', { className: 'fa-solid fa-xmark', 'aria-hidden': 'true' })])
            ]));
        }
        if (!state.steps.length) {
            els.canvas.appendChild(el('div', { className: 'dd-empty' }, [
                el('i', { className: 'fa-solid fa-bolt dd-empty__icon', 'aria-hidden': 'true' }),
                el('p', { className: 'dd-empty__title', text: 'Start with a trigger' }),
                el('p', { className: 'dd-empty__text', text: 'Pick a trigger from the palette: it decides when the rule runs and which findings it considers.' })
            ]));
            return;
        }
        state.steps.forEach(function (step, index) {
            var meta = types[step.type] || { label: step.type, category: '' };
            if (index > 0) {
                var previous = state.steps[index - 1];
                var edge = el('div', { className: 'pro-rules-edge', 'aria-hidden': 'true' });
                if (data.linear && firstOutput(previous.type) !== 'out') { edge.appendChild(el('span', { text: firstOutput(previous.type) })); }
                els.canvas.appendChild(edge);
            }
            var stats = statsText(step);
            var trace = state.trace[step.id];
            els.canvas.appendChild(el('button', {
                type: 'button', className: 'pro-rules-node ' + catClass(meta.category) + (state.selected === index ? ' is-selected' : ''),
                'aria-pressed': state.selected === index ? 'true' : 'false', 'data-step': index,
                onclick: function () { state.selected = index; render(); }
            }, [
                el('div', { className: 'pro-rules-node__cat' }, [el('i', { className: 'fa-solid ' + (CAT_ICON[meta.category] || 'fa-circle'), 'aria-hidden': 'true' }), meta.category]),
                el('div', { className: 'pro-rules-node__label', text: step.name || meta.label }),
                el('div', { className: 'pro-rules-node__type pro-rules-mono', text: step.type }),
                stats ? el('div', { className: 'pro-rules-node__stats', text: stats }) : null,
                trace && trace.error ? el('div', { className: 'pro-rules-node__error', text: trace.error }) : null
            ]));
        });
    }

    /* ------------------------------------------------------------------ inspector */

    function renderInspector() {
        els.inspector.textContent = '';
        var step = state.selected === null ? null : state.steps[state.selected];
        if (!step) {
            els.inspector.appendChild(el('h3', { className: 'text-base font-bold m-0 mb-2', text: 'Rule Basics' }));
            var list = el('ol', { className: 'ps-5 m-0 text-sm flex flex-col gap-2 list-decimal' });
            [
                'A trigger decides when the rule runs and which findings flow through it: by hand, on a schedule, or when an import lands.',
                'Steps run top to bottom. An If / Filter step lets matching findings continue and stops the rest.',
                'Finding steps change findings the way the finding page does, so notes, Jira sync and notifications behave as they do by hand.',
                'Egress steps alert, email or call a webhook. In simulate mode they are recorded as deliveries and never sent.'
            ].forEach(function (text) { list.appendChild(el('li', { text: text })); });
            els.inspector.appendChild(list);
            els.inspector.appendChild(el('p', { className: 'pro-rules-help mt-3', text: 'Select a step to configure it. Preview shows what the rule would change without writing anything.' }));
            return;
        }
        var meta = types[step.type];
        els.inspector.appendChild(el('div', { className: 'flex items-start gap-2 mb-2 ' + catClass(meta.category) }, [
            el('div', { className: 'flex-1' }, [
                el('p', { className: 'pro-rules-node__cat m-0' }, [meta.category]),
                el('h3', { className: 'text-base font-bold m-0', text: meta.label }),
                el('p', { className: 'pro-rules-mono pro-rules-node__type m-0', text: step.type })
            ]),
            el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm dd-btn--icon', 'aria-label': 'Close inspector',
                onclick: function () { state.selected = null; render(); } }, [el('i', { className: 'fa-solid fa-xmark', 'aria-hidden': 'true' })])
        ]));
        if (meta.description) { els.inspector.appendChild(el('p', { className: 'pro-rules-help mb-3', text: meta.description })); }
        var nameField = field('Step name', el('input', { className: 'dd-input dd-input--sm', value: step.name || '', placeholder: meta.label, maxlength: '255', disabled: readOnly,
            oninput: function (e) { step.name = e.target.value; renderCanvas(); refreshSave(); } }));
        els.inspector.appendChild(nameField);
        meta.config_schema.forEach(function (schema) {
            if (!visible(schema, step.config)) { return; }
            els.inspector.appendChild(renderField(step, schema));
        });
        if (!readOnly) {
            var index = state.selected;
            var actions = el('div', { className: 'flex flex-wrap gap-2 mt-2' });
            if (meta.category !== 'Triggers') {
                actions.appendChild(el('button', { type: 'button', className: 'dd-btn dd-btn--secondary dd-btn--sm', disabled: index <= 1,
                    onclick: function () { move(index, -1); } }, [el('i', { className: 'fa-solid fa-arrow-up', 'aria-hidden': 'true' }), 'Move Up']));
                actions.appendChild(el('button', { type: 'button', className: 'dd-btn dd-btn--secondary dd-btn--sm', disabled: index >= state.steps.length - 1,
                    onclick: function () { move(index, 1); } }, [el('i', { className: 'fa-solid fa-arrow-down', 'aria-hidden': 'true' }), 'Move Down']));
            }
            actions.appendChild(el('button', { type: 'button', className: 'dd-btn dd-btn--outlined dd-btn--sm pro-rules-delete',
                onclick: function () { state.steps.splice(index, 1); state.selected = null; render(); } },
                [el('i', { className: 'fa-solid fa-trash', 'aria-hidden': 'true' }), 'Delete Node']));
            els.inspector.appendChild(actions);
        }
    }

    function move(index, delta) {
        var target = index + delta;
        if (target < 1 || target >= state.steps.length) { return; }
        var step = state.steps.splice(index, 1)[0];
        state.steps.splice(target, 0, step);
        state.selected = target;
        render();
    }

    function visible(schema, config) {
        var rule = schema.visible_when;
        if (!rule) { return true; }
        var value = config[rule.field];
        if (rule['in']) { return rule['in'].indexOf(String(value)) !== -1; }
        if (rule.not_in) { return rule.not_in.indexOf(String(value)) === -1; }
        if ('equals' in rule) { return (value === undefined || value === '' ? null : value) === rule.equals; }
        return true;
    }

    var uid = 0;
    function field(label, control, help) {
        var id = 'rule-field-' + (++uid);
        if (control.tagName && /INPUT|SELECT|TEXTAREA/.test(control.tagName)) { control.id = id; }
        return el('div', { className: 'pro-rules-field' }, [
            el('label', { 'for': id, text: label }), control, help ? el('p', { className: 'pro-rules-help', text: help }) : null
        ]);
    }

    function changed(rerender) {
        if (rerender) { renderInspector(); }
        renderCanvas();
        refreshSave();
    }

    function selectEl(options, value, onchange, extra) {
        var select = el('select', Object.assign({ className: 'dd-select dd-select--sm', disabled: readOnly }, extra || {}));
        options.forEach(function (o) {
            var option = el('option', { value: o.value, text: o.label + (o.disabled && o.help ? ' (' + o.help + ')' : '') });
            if (o.disabled) { option.disabled = true; }
            if (String(o.value) === String(value)) { option.selected = true; }
            select.appendChild(option);
        });
        select.addEventListener('change', function () { onchange(select); });
        return select;
    }

    function multiSelect(options, values, onchange) {
        var select = el('select', { className: 'dd-select', multiple: true, size: String(Math.min(6, Math.max(3, options.length))), disabled: readOnly });
        var chosen = (values || []).map(String);
        options.forEach(function (o) {
            var option = el('option', { value: String(o.id), text: o.name || o.username });
            option.selected = chosen.indexOf(String(o.id)) !== -1;
            select.appendChild(option);
        });
        select.addEventListener('change', function () {
            onchange(Array.prototype.filter.call(select.options, function (o) { return o.selected; }).map(function (o) { return parseInt(o.value, 10); }));
        });
        return select;
    }

    function renderField(step, schema) {
        var config = step.config, key = schema.key, value = config[key];
        switch (schema.type) {
        case 'select':
            return field(schema.label, selectEl(schema.options, value, function (s) { config[key] = s.value; changed(true); }), schema.help);
        case 'number':
            return field(schema.label, el('input', { type: 'number', className: 'dd-input dd-input--sm', value: value, min: '1', disabled: readOnly,
                oninput: function (e) { config[key] = e.target.value === '' ? '' : Number(e.target.value); changed(false); } }), schema.help);
        case 'boolean':
            var box = el('input', { type: 'checkbox', className: 'dd-checkbox', disabled: readOnly,
                onchange: function (e) { config[key] = e.target.checked; changed(false); } });
            box.checked = !!value;
            return el('div', { className: 'pro-rules-field' }, [el('label', { className: 'inline-flex items-center gap-2' }, [box, schema.label]),
                schema.help ? el('p', { className: 'pro-rules-help', text: schema.help }) : null]);
        case 'string':
            return field(schema.label, el('input', { className: 'dd-input dd-input--sm', value: value || '', disabled: readOnly,
                oninput: function (e) { config[key] = e.target.value; changed(false); } }), schema.help);
        case 'template':
            var help = (schema.help ? schema.help + ' ' : '') + 'Tokens: ' + vocab.template_tokens.map(function (t) { return '{{ ' + t.value + ' }}'; }).join(', ');
            return field(schema.label, el('textarea', { className: 'dd-input dd-input--sm', rows: '3', disabled: readOnly, text: value || '',
                oninput: function (e) { config[key] = e.target.value; changed(false); } }), help);
        case 'chip_list':
            return field(schema.label, el('input', { className: 'dd-input dd-input--sm', value: (value || []).join(', '), placeholder: 'Comma separated', disabled: readOnly,
                oninput: function (e) { config[key] = e.target.value.split(',').map(function (v) { return v.trim(); }).filter(Boolean); changed(false); } }), schema.help);
        case 'assets':
            if (!data.options.assets.length) { return field(schema.label, el('p', { className: 'pro-rules-help', text: 'You cannot edit any asset.' })); }
            return field(schema.label, multiSelect(data.options.assets, value, function (ids) { config[key] = ids; changed(false); }), schema.help);
        case 'users':
            return field(schema.label, multiSelect(data.options.users, value, function (ids) { config[key] = ids; changed(false); }), schema.help);
        case 'connection':
            var conns = (data.options && data.options.connections && data.options.connections[step.type]) || [];
            if (!conns.length) {
                return field(schema.label, el('p', { className: 'pro-rules-help', text: 'No connection configured for this channel.' }));
            }
            // The first connection is the one shown, so it is the one saved until another is picked
            if (!value && !readOnly) { config[key] = conns[0].value; }
            return field(schema.label, selectEl(conns, value || (conns[0] && conns[0].value), function (s) {
                config[key] = s.value; changed(true);
            }), schema.help);
        case 'webhook_endpoint':
            var options = [{ value: '', label: '— A URL instead —' }].concat(data.options.endpoints.map(function (e) {
                return { value: String(e.id), label: e.name + (e.status && e.status.indexOf('active') !== 0 ? ' (' + e.status + ')' : '') };
            }));
            return field(schema.label, selectEl(options, value === null || value === undefined ? '' : value, function (s) {
                config[key] = s.value === '' ? null : parseInt(s.value, 10); changed(true);
            }), schema.help);
        case 'secret':
            return field(schema.label, el('input', { type: 'password', className: 'dd-input dd-input--sm', autocomplete: 'new-password', disabled: readOnly,
                placeholder: config.secret_set ? 'Set: leave empty to keep it' : 'Not set',
                oninput: function (e) { config.secret = e.target.value; changed(false); } }), schema.help);
        case 'conditions':
            return renderConditions(step, schema);
        case 'webhook_receiver':
            var receivers = [{ value: '', label: '— Pick a receiver —' }].concat((data.options.webhook_receivers || []).map(function (r) {
                return { value: String(r.id), label: r.name };
            }));
            return field(schema.label, selectEl(receivers, value === null || value === undefined ? '' : value, function (s) {
                config[key] = s.value === '' ? null : parseInt(s.value, 10); changed(true);
            }), schema.help);
        case 'report_template':
            var templates = [{ value: '', label: '— Pick a template —' }].concat((data.options.report_templates || []).map(function (t) {
                return { value: String(t.id), label: t.name };
            }));
            return field(schema.label, selectEl(templates, value === null || value === undefined ? '' : value, function (s) {
                config[key] = s.value === '' ? null : parseInt(s.value, 10); changed(true);
            }), schema.help);
        case 'item_path':
            return field(schema.label, el('input', { className: 'dd-input dd-input--sm font-mono', value: value || '', placeholder: 'data.alerts', disabled: readOnly,
                oninput: function (e) { config[key] = e.target.value; changed(false); } }), schema.help);
        case 'mappings':
            return renderMappings(step, schema);
        default:
            return field(schema.label, el('p', { className: 'pro-rules-help', text: 'Unsupported field' }));
        }
    }

    function renderConditions(step, schema) {
        var config = step.config, key = schema.key;
        config[key] = config[key] || [];
        var wrap = el('div', { className: 'pro-rules-field' }, [el('span', { className: 'pro-rules-field__label', text: schema.label })]);
        var extra = webhookFields();
        extra.forEach(function (f) { fields[f.value] = f; });
        config[key].forEach(function (row, index) {
            var meta = fields[row.path] || vocab.finding_fields[0];
            var groups = {};
            extra.concat(vocab.finding_fields).forEach(function (f) { (groups[f.group] = groups[f.group] || []).push(f); });
            var path = el('select', { className: 'dd-select dd-select--sm', disabled: readOnly, 'aria-label': 'Path' });
            Object.keys(groups).forEach(function (group) {
                var optgroup = el('optgroup', { label: group });
                groups[group].forEach(function (f) {
                    var option = el('option', { value: f.value, text: f.label + ' (' + f.value + ')' });
                    option.selected = f.value === row.path;
                    optgroup.appendChild(option);
                });
                path.appendChild(optgroup);
            });
            path.addEventListener('change', function () {
                var f = fields[path.value];
                row.path = path.value;
                if (f.operators.indexOf(row.op) === -1) { row.op = f.operators[0]; }
                row.value = defaultValue(f, row.op);
                changed(true);
            });
            var op = selectEl(meta.operators.map(function (o) { return { value: o, label: operatorLabels[o] }; }), row.op, function (s) {
                row.op = s.value;
                row.value = defaultValue(meta, row.op);
                changed(true);
            }, { 'aria-label': 'Operator' });
            wrap.appendChild(el('div', { className: 'pro-rules-cond' }, [
                el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm dd-btn--icon', 'aria-label': 'Remove condition', disabled: readOnly,
                    onclick: function () { config[key].splice(index, 1); changed(true); } }, [el('i', { className: 'fa-solid fa-xmark', 'aria-hidden': 'true' })]),
                el('div', { className: 'pro-rules-cond__fields' }, [path, op, valueControl(meta, row)])
            ]));
        });
        if (!readOnly) {
            wrap.appendChild(el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm self-start',
                onclick: function () {
                    var f = fields['finding.severity'];
                    config[key].push({ path: f.value, op: 'eq', value: defaultValue(f, 'eq') });
                    changed(true);
                } }, [el('i', { className: 'fa-solid fa-plus', 'aria-hidden': 'true' }), 'Add Condition']));
        }
        if (schema.help) { wrap.appendChild(el('p', { className: 'pro-rules-help', text: schema.help })); }
        return wrap;
    }

    function renderMappings(step, schema) {
        var config = step.config, key = schema.key;
        config[key] = config[key] || [];
        var wrap = el('div', { className: 'pro-rules-field' }, [el('span', { className: 'pro-rules-field__label', text: schema.label })]);
        var transforms = [{ value: '', label: 'No transform' }].concat(vocab.transforms || []);
        config[key].forEach(function (row, index) {
            function text(prop, placeholder, label) {
                return el('input', { className: 'dd-input dd-input--sm' + (prop === 'path' ? ' font-mono' : ''), value: row[prop] || '', placeholder: placeholder,
                    disabled: readOnly, 'aria-label': label, oninput: function (e) { row[prop] = e.target.value; changed(false); } });
            }
            var required = el('input', { type: 'checkbox', className: 'dd-checkbox', disabled: readOnly,
                onchange: function (e) { row.required = e.target.checked; changed(false); } });
            required.checked = !!row.required;
            wrap.appendChild(el('div', { className: 'pro-rules-cond' }, [
                el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm dd-btn--icon', 'aria-label': 'Remove field', disabled: readOnly,
                    onclick: function () { config[key].splice(index, 1); changed(true); } }, [el('i', { className: 'fa-solid fa-xmark', 'aria-hidden': 'true' })]),
                el('div', { className: 'pro-rules-cond__fields' }, [
                    text('name', 'name', 'Field name'),
                    text('path', 'webhook.payload.key', 'Path'),
                    selectEl(transforms, row.transform || '', function (s) { row.transform = s.value; changed(false); }, { 'aria-label': 'Transform' }),
                    selectEl(vocab.field_types || [], row.type || 'string', function (s) { row.type = s.value; changed(false); }, { 'aria-label': 'Type' }),
                    text('default', 'Default', 'Default value'),
                    el('label', { className: 'inline-flex items-center gap-2 text-sm' }, [required, 'Required'])
                ])
            ]));
        });
        if (!readOnly) {
            wrap.appendChild(el('button', { type: 'button', className: 'dd-btn dd-btn--text dd-btn--sm self-start',
                onclick: function () {
                    config[key].push({ name: '', path: 'webhook.payload.', transform: '', type: 'string', default: '', required: false });
                    changed(true);
                } }, [el('i', { className: 'fa-solid fa-plus', 'aria-hidden': 'true' }), 'Add Field']));
        }
        if (schema.help) { wrap.appendChild(el('p', { className: 'pro-rules-help', text: schema.help })); }
        return wrap;
    }

    function defaultValue(meta, op) {
        if (noValueOps.indexOf(op) !== -1) { return null; }
        if (dayOps.indexOf(op) !== -1) { return 30; }
        if (listValueOps.indexOf(op) !== -1) { return meta.choices.length ? [meta.choices[0]] : []; }
        if (meta.type === 'boolean') { return true; }
        if (meta.choices.length) { return meta.choices[0]; }
        return '';
    }

    function valueControl(meta, row) {
        if (noValueOps.indexOf(row.op) !== -1) {
            return el('input', { className: 'dd-input dd-input--sm', disabled: true, placeholder: 'No value needed', 'aria-label': 'Value' });
        }
        var set = function (v) { row.value = v; changed(false); };
        if (dayOps.indexOf(row.op) !== -1) {
            return el('input', { type: 'number', min: '0', className: 'dd-input dd-input--sm', value: row.value, disabled: readOnly, 'aria-label': 'Days',
                oninput: function (e) { set(e.target.value === '' ? '' : parseInt(e.target.value, 10)); } });
        }
        if (meta.type === 'boolean') {
            return selectEl([{ value: 'true', label: 'true' }, { value: 'false', label: 'false' }], String(row.value), function (s) { set(s.value === 'true'); }, { 'aria-label': 'Value' });
        }
        if (listValueOps.indexOf(row.op) !== -1) {
            var current = Array.isArray(row.value) ? row.value.join(', ') : (row.value || '');
            return el('input', { className: 'dd-input dd-input--sm', value: current, placeholder: meta.choices.length ? meta.choices.join(', ') : 'Comma separated', disabled: readOnly, 'aria-label': 'Values',
                oninput: function (e) { set(e.target.value.split(',').map(function (v) { return v.trim(); }).filter(Boolean)); } });
        }
        if (meta.choices.length) {
            return selectEl(meta.choices.map(function (c) { return { value: c, label: c }; }), row.value, function (s) { set(s.value); }, { 'aria-label': 'Value' });
        }
        var inputType = meta.type === 'number' ? 'number' : (meta.type === 'date' || meta.type === 'datetime') ? 'date' : 'text';
        return el('input', { type: inputType, step: meta.type === 'number' ? 'any' : null, className: 'dd-input dd-input--sm', value: row.value === null ? '' : row.value, disabled: readOnly, 'aria-label': 'Value',
            placeholder: row.op === 'matches' ? 'Pattern, e.g. ^tests?/' : '',
            oninput: function (e) { set(meta.type === 'number' && e.target.value !== '' ? Number(e.target.value) : e.target.value); } });
    }

    /* ------------------------------------------------------------------ actions */

    function busy(button, on) {
        if (!button) { return; }
        button.disabled = on;
        button.setAttribute('aria-busy', on ? 'true' : 'false');
    }

    function call(url, body) {
        return DDPro.fetchJSON(url, { method: 'POST', body: body }).catch(function (error) {
            if (error && error.data) { return error.data; }
            throw error;
        });
    }

    function doValidate(button) {
        busy(button, true);
        call(data.urls.validate, payload()).then(function (result) {
            showErrors(result.errors);
            if (!result.errors || !result.errors.length) { toast('No problems found.', 'success'); }
        }).catch(function () { toast('Validation failed. Try again.', 'error'); }).finally(function () { busy(button, false); });
    }

    function doPreview(button) {
        busy(button, true);
        var body = payload();
        body.limit = parseInt(els.limit.value, 10) || data.preview['default'];
        call(data.urls.preview, body).then(function (result) {
            showErrors(result.errors);
            if (result.errors && result.errors.length) { return; }
            state.trace = {};
            result.nodes.forEach(function (n) { state.trace[n.node_id] = n; });
            state.traceLabel = { id: null, status: result.error ? 'Error' : 'Preview', status_code: result.error ? 'E' : 'S', trigger: 'nothing was written' };
            renderCanvas();
            openPreviewDrawer(result);
        }).catch(function () { toast('Preview failed. Try again.', 'error'); }).finally(function () { busy(button, false); });
    }

    function openPreviewDrawer(result) {
        var body = el('div', { className: 'flex flex-col gap-3' });
        body.appendChild(el('p', { className: 'm-0 text-sm', text:
            'Previewed ' + result.scanned + ' finding(s)' + (result.truncated ? ' (capped at the preview limit)' : '') +
            ': ' + result.changed + ' would change. Nothing was written and nothing was recorded.' +
            ' Event triggers are previewed over the findings in their scope, most severe first.' }));
        if (result.error) { body.appendChild(el('div', { className: 'dd-alert dd-alert--danger', text: result.error })); }
        result.nodes.forEach(function (n) {
            var card = el('div', { className: 'dd-card dd-card--small' }, [el('div', { className: 'dd-card__body' }, [
                el('p', { className: 'm-0 font-semibold', text: n.label }),
                el('p', { className: 'm-0 pro-rules-mono pro-rules-node__type', text: n.node_type }),
                el('p', { className: 'm-0 text-sm', text: statsText({ id: n.node_id, type: n.node_type }) || '' })
            ])]);
            if (n.changes && n.changes.length) {
                var list = el('ul', { className: 'm-0 mt-2 ps-5 list-disc text-sm' });
                n.changes.forEach(function (c) {
                    var detail = Object.keys(c.change).map(function (k) { return k + ': ' + JSON.stringify(c.change[k]); }).join('; ');
                    list.appendChild(el('li', {}, [el('a', { href: '/finding/' + c.finding_id, text: '#' + c.finding_id + ' ' + c.title }), ' (' + c.severity + ') ' + detail]));
                });
                card.firstChild.appendChild(list);
            }
            body.appendChild(card);
        });
        if (window.DDPro && DDPro.drawer) { DDPro.drawer.open(body, { title: 'Preview' }); }
    }

    function doSave(button) {
        busy(button, true);
        call(data.urls.save, payload()).then(function (result) {
            if (!result.ok) { showErrors(result.errors); return; }
            showErrors([]);
            if (!data.rule) { savedSnapshot = snapshot(); window.location.assign(result.url); return; }
            data.graph = result.graph;
            data.rule.version = result.version;
            var versionEl = document.querySelector('[data-rule-version]');
            if (versionEl) { versionEl.textContent = result.version; }
            state.steps = orderedSteps(result.graph);
            savedSnapshot = snapshot();
            render();
            toast('Saved as version ' + result.version + '.', 'success');
        }).catch(function () { toast('Saving failed. Try again.', 'error'); }).finally(function () { busy(button, false); refreshSave(); });
    }

    function doRun(button) {
        if (dirty() && !window.confirm('Run Now runs the saved version of this rule, not your unsaved changes. Run it anyway?')) { return; }
        busy(button, true);
        DDPro.fetchJSON(data.urls.run, { method: 'POST' }).then(function (result) {
            toast(result.message, 'success');
        }).catch(function () { toast('The run could not be queued.', 'error'); }).finally(function () { busy(button, false); });
    }

    root.addEventListener('click', function (event) {
        var button = event.target.closest('[data-rule-action]');
        if (!button) { return; }
        var action = button.getAttribute('data-rule-action');
        if (action === 'validate') { doValidate(button); }
        else if (action === 'preview') { doPreview(button); }
        else if (action === 'save') { doSave(button); }
        else if (action === 'run') { doRun(button); }
    });

    window.addEventListener('beforeunload', function (event) {
        if (data.can_save && dirty()) { event.preventDefault(); event.returnValue = ''; }
    });

    function render() {
        renderPalette();
        renderCanvas();
        renderInspector();
        refreshSave();
    }

    renderMode();
    render();
})();
