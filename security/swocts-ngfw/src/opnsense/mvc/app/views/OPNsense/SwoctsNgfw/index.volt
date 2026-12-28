{#
 # Copyright (C) 2026 RobChaykoski
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
$(document).ready(function() {
    mapDataToFormUI({'frm_GeneralSettings': "/api/swoctsngfw/settings/get"}).done(function() {
        $('.selectpicker').selectpicker('refresh');
    });

    function refreshNgfwStatus(showText) {
        ajaxGet("/api/swoctsngfw/status/status", {}, function(data, status) {
            const pretty = JSON.stringify(data, null, 1);
            if (showText) {
                $('#ngfw_compile_result').text(pretty);
            } else {
                $('#ngfw_status').text(pretty);
            }
        });
    }
    refreshNgfwStatus(false);

    $("#saveAct").click(function() {
        $("#saveAct_progress").addClass("fa fa-spinner fa-pulse");
        saveFormToEndpoint("/api/swoctsngfw/settings/set", 'frm_GeneralSettings', function() {
            $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
            refreshNgfwStatus(false);
        }, false, function() {
            $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
        });
    });

    $("#compileAct").click(function() {
        $("#compileAct_progress").addClass("fa fa-spinner fa-pulse");
        saveFormToEndpoint("/api/swoctsngfw/settings/set", 'frm_GeneralSettings', function() {
            ajaxCall("/api/swoctsngfw/status/compile", {}, function(data, status) {
                $('#ngfw_compile_result').text(JSON.stringify(data, null, 1));
                $("#compileAct_progress").removeClass("fa fa-spinner fa-pulse");
                refreshNgfwStatus(false);
            });
        }, true, function() {
            $("#compileAct_progress").removeClass("fa fa-spinner fa-pulse");
        });
    });

    function runAction(button, endpoint, progressId) {
        $("#" + progressId).addClass("fa fa-spinner fa-pulse");
        saveFormToEndpoint("/api/swoctsngfw/settings/set", 'frm_GeneralSettings', function() {
            ajaxCall(endpoint, {}, function(data, status) {
                $('#ngfw_compile_result').text(JSON.stringify(data, null, 1));
                $("#" + progressId).removeClass("fa fa-spinner fa-pulse");
                refreshNgfwStatus(false);
            });
        }, true, function() {
            $("#" + progressId).removeClass("fa fa-spinner fa-pulse");
        });
    }
    $("#diffAct").click(function() { runAction(this, "/api/swoctsngfw/status/diff", "diffAct_progress"); });
    $("#applyAct").click(function() { runAction(this, "/api/swoctsngfw/status/apply", "applyAct_progress"); });
    $("#rollbackAct").click(function() { runAction(this, "/api/swoctsngfw/status/rollback", "rollbackAct_progress"); });

    $("#approveAct").click(function() {
        $("#approveAct_progress").addClass("fa fa-spinner fa-pulse");
        saveFormToEndpoint("/api/swoctsngfw/settings/set", 'frm_GeneralSettings', function() {
            ajaxCall("/api/swoctsngfw/status/approve", {}, function(data, status) {
                $('#ngfw_compile_result').text(JSON.stringify(data, null, 1));
                $("#approveAct_progress").removeClass("fa fa-spinner fa-pulse");
                refreshNgfwStatus(false);
            });
        }, true, function() {
            $("#approveAct_progress").removeClass("fa fa-spinner fa-pulse");
        });
    });

    $("#applyLiveAct").click(function() {
        const token = window.prompt("{{ lang._('Paste the approval token from Create approval to run the explicit reload hooks:') }}");
        if (!token) {
            return;
        }
        $("#applyLiveAct_progress").addClass("fa fa-spinner fa-pulse");
        ajaxCall("/api/swoctsngfw/status/applyLive", {approval_token: token}, function(data, status) {
            $('#ngfw_compile_result').text(JSON.stringify(data, null, 1));
            $("#applyLiveAct_progress").removeClass("fa fa-spinner fa-pulse");
            refreshNgfwStatus(false);
        });
    });
});
</script>

<div class="content-box">
    {{ partial('layout_partials/base_form', ['fields': general, 'id': 'frm_GeneralSettings']) }}
    <div class="col-md-12">
        <hr />
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ lang._('Save') }}</b> <i id="saveAct_progress"></i></button>
        <button class="btn btn-default" id="compileAct" type="button"><b>{{ lang._('Save and compile policy preview') }}</b> <i id="compileAct_progress"></i></button>
        <button class="btn btn-default" id="diffAct" type="button"><b>{{ lang._('Diff staging') }}</b> <i id="diffAct_progress"></i></button>
        <button class="btn btn-default" id="applyAct" type="button"><b>{{ lang._('Apply to staging') }}</b> <i id="applyAct_progress"></i></button>
        <button class="btn btn-warning" id="rollbackAct" type="button"><b>{{ lang._('Rollback staging') }}</b> <i id="rollbackAct_progress"></i></button>
        <button class="btn btn-default" id="approveAct" type="button"><b>{{ lang._('Create approval token') }}</b> <i id="approveAct_progress"></i></button>
        <button class="btn btn-danger" id="applyLiveAct" type="button"><b>{{ lang._('Apply live (approved)') }}</b> <i id="applyLiveAct_progress"></i></button>
        <span class="help-block">{{ lang._('Compile writes reviewable artifacts; staged apply/rollback copies verified files to the staging directory with backups and does not reload live services.') }}</span>
    </div>
</div>

<div class="content-box">
    <div class="col-md-12">
        <h3>{{ lang._('Current status') }}</h3>
        <pre id="ngfw_status">{{ lang._('Loading status...') }}</pre>
        <h3>{{ lang._('Compile result') }}</h3>
        <pre id="ngfw_compile_result"></pre>
    </div>
</div>
