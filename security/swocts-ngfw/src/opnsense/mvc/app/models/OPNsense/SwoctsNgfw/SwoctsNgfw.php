<?php

/*
 * Copyright (C) 2026 RobChaykoski
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\SwoctsNgfw;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class SwoctsNgfw extends BaseModel
{
    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $general = $this->general;

        if ((string)$general->enabled === '1') {
            $allow = array_filter(array_map('trim', explode(',', (string)$general->management_allow)));
            if (empty($allow)) {
                $messages->appendMessage(
                    new Message(
                        gettext('At least one protected management CIDR is required when SWOCTS NGFW is enabled.'),
                        $general->management_allow->__reference
                    )
                );
            }
            if ((string)$general->mode === 'block') {
                foreach ($allow as $cidr) {
                    if (!preg_match('/^[0-9a-fA-F:.\/]+$/', $cidr)) {
                        $messages->appendMessage(
                            new Message(
                                gettext('Management allow list contains an invalid CIDR entry.'),
                                $general->management_allow->__reference
                            )
                        );
                        break;
                    }
                }
            }
        }

        return $messages;
    }
}
