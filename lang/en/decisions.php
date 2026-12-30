<?php

/** E-mails about decisions. The subject gets the name of the server in front, the text at its end. */
return [
    'ask_subject' => 'A question about :api',
    'ask' => "Hello :name,\n\n:asker asks you to decide who gets which data of :api:for.\n\nOpen this page to answer:\n:address\n\n"
        . "Please answer by :day. No answer is a no: then nothing changes.\nThe page works without an account. If you did not expect this, do not open it and tell :asker.",
    'for' => ' (:what)',

    'remind_subject' => 'Still open: a question about :api',
    'remind' => "Hello :name,\n\nthe question of :asker about :api:for is still open.\n\nOpen this page to answer:\n:address\n\n"
        . "Please answer by :day. No answer is a no: then nothing changes.",

    'deputy_subject' => 'A question about :api, for :person',
    'deputy' => "Hello :name,\n\n:person was asked who gets which data of :api:for and has not answered yet. You stand in for :person, so you can answer as well.\n\n"
        . "Open this page to answer:\n:address\n\nPlease answer by :day. No answer is a no: then nothing changes.",

    'again_subject' => 'Is this still right? A question about :api',
    'again' => "Hello :name,\n\non :said :who decided who gets which data of :api, until :until. Is it still right?\n\nOpen this page to answer:\n:address\n\n"
        . "Until somebody answers, it stays as it is.",

    'problem_subject' => 'An answer about :api could not be taken',
    'problem' => "Hello :name,\n\n:person answered your question about :api:for, and nothing was changed: :reason\n\nLook at it in the interface and ask again if you still need an answer.",
    'problem_changed' => 'the setting was changed since you asked.',
    'problem_gone' => 'the role or the API is not there any more.',
    'problem_not_decider' => 'this person does not decide about this API any more.',
];
