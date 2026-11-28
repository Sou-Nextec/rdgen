// Nextec: Ctrl+V digita o texto copiado quando a máquina remota está na tela de login, de bloqueio ou do UAC.
//
// Problema: o técnico copia uma senha no próprio computador e aperta Ctrl+V na máquina do cliente. Na tela de login, na
// tela de bloqueio e no pedido de permissão do UAC (área de trabalho segura do Windows), a área de transferência
// sincronizada não chega ao campo de senha e nada é colado. Só funcionava pelo botão "Colar área de transferência" da
// barra superior, que digita o texto.
//
// Solução, no lado da máquina remota (servidor do RustDesk): guardar o último texto que o técnico mandou pela área de
// transferência nesta conexão e, quando chegar Ctrl+V com uma dessas telas ativa, digitar esse texto (o mesmo que o
// botão faz) em vez de repassar o Ctrl+V. Fora dessas telas nada muda: o Ctrl+V segue como sempre.
//
// Limites de segurança: só texto de 1 a MAX_CARACTERES caracteres, sem quebra de linha nem caractere de controle (um
// Enter digitado sozinho enviaria o formulário); Ctrl+Shift+V, Ctrl+Alt+V e afins não são tratados; a permissão de área
// de transferência da sessão é conferida ao receber o texto E na hora de colar, e desligá-la apaga o texto guardado; o
// texto fica só na memória da conexão e some quando ela fecha; nunca vai para log.
//
// Este arquivo só usa `std`: o CI roda `rustc --test` nele sem compilar o RustDesk. O arquivo vai para
// `src/nextec_colar.rs` do RustDesk e é ligado por `.github/patches/colarDigitando.diff`.
#![allow(dead_code)]

/// Tamanho máximo do texto digitado (senhas e códigos; texto maior segue o Ctrl+V normal).
pub const MAX_CARACTERES: usize = 256;

/// Tecla de um evento de teclado, já traduzida do modo de teclado do RustDesk (mapa, tradução ou legado).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tecla {
    CtrlEsquerdo,
    CtrlDireito,
    /// Shift, Alt, AltGr ou Windows (0 a 5: Shift esq., Shift dir., Alt, AltGr, Win esq., Win dir.).
    OutroModificador(u8),
    V,
    Outra,
}

/// Evento de teclado reduzido ao que a decisão precisa.
#[derive(Clone, Copy, Debug)]
pub struct Evento {
    pub tecla: Tecla,
    /// Tecla descendo (`down` ou `press` do RustDesk).
    pub descendo: bool,
    /// Ctrl informado na lista de modificadores do próprio evento (modo legado).
    pub ctrl_no_evento: bool,
    /// Shift, Alt ou Windows informado na lista de modificadores do próprio evento.
    pub outro_no_evento: bool,
}

/// Estado por conexão.
#[derive(Default, Debug)]
pub struct Estado {
    texto: Option<String>,
    ctrl: u8,
    outros: u8,
}

/// Texto que pode ser digitado com segurança.
pub fn texto_aceito(texto: &str) -> bool {
    let n = texto.chars().count();
    n >= 1 && n <= MAX_CARACTERES && !texto.chars().any(|c| c.is_control())
}

impl Estado {
    /// Chamado a cada área de transferência recebida do técnico. `None` (imagem, arquivo, texto inválido) esquece o
    /// texto anterior: o Ctrl+V seguinte volta ao normal.
    pub fn texto_recebido(&mut self, texto: Option<String>) {
        self.texto = texto.filter(|t| texto_aceito(t));
    }

    /// Apaga o texto guardado. Chamar quando a permissão de área de transferência da sessão for desligada.
    pub fn esquecer(&mut self) {
        self.texto = None;
    }

    /// Chamado a cada evento de teclado. Devolve o texto a digitar quando o evento é um Ctrl+V que deve virar
    /// digitação; nesse caso o evento não deve ser repassado. `clipboard_permitido` é a permissão de área de
    /// transferência da sessão AGORA: desligada, o texto guardado é apagado e nada é digitado. `tela_protegida` só é
    /// consultada quando o resto já permite digitar.
    pub fn tecla(
        &mut self,
        e: Evento,
        clipboard_permitido: bool,
        tela_protegida: impl FnOnce() -> bool,
    ) -> Option<String> {
        if !clipboard_permitido {
            self.esquecer();
        }
        match e.tecla {
            Tecla::CtrlEsquerdo => marcar(&mut self.ctrl, 0, e.descendo),
            Tecla::CtrlDireito => marcar(&mut self.ctrl, 1, e.descendo),
            Tecla::OutroModificador(i) => marcar(&mut self.outros, i.min(7), e.descendo),
            Tecla::V => {
                let ctrl = self.ctrl != 0 || e.ctrl_no_evento;
                let outros = self.outros != 0 || e.outro_no_evento;
                if e.descendo && ctrl && !outros {
                    if let Some(texto) = &self.texto {
                        if tela_protegida() {
                            return Some(texto.clone());
                        }
                    }
                }
            }
            Tecla::Outra => {}
        }
        None
    }
}

fn marcar(bits: &mut u8, i: u8, descendo: bool) {
    if descendo {
        *bits |= 1 << i;
    } else {
        *bits &= !(1 << i);
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    fn ev(tecla: Tecla, descendo: bool) -> Evento {
        Evento {
            tecla,
            descendo,
            ctrl_no_evento: false,
            outro_no_evento: false,
        }
    }

    fn com_senha() -> Estado {
        let mut e = Estado::default();
        e.texto_recebido(Some("S3nh@Forte#2026".to_owned()));
        e
    }

    // Regressão do defeito: Ctrl+V na tela de login não colava a senha copiada pelo técnico.
    #[test]
    fn ctrl_v_na_tela_protegida_digita_o_texto() {
        let mut e = com_senha();
        assert_eq!(e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true), None);
        assert_eq!(
            e.tecla(ev(Tecla::V, true), true, || true),
            Some("S3nh@Forte#2026".to_owned())
        );
    }

    #[test]
    fn ctrl_direito_tambem_vale() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::CtrlDireito, true), true, || true);
        assert!(e.tecla(ev(Tecla::V, true), true, || true).is_some());
    }

    #[test]
    fn fora_da_tela_protegida_o_ctrl_v_segue_normal() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || false), None);
    }

    #[test]
    fn v_sem_ctrl_e_v_subindo_nao_digitam() {
        let mut e = com_senha();
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, false), true, || true), None);
        // Soltou o Ctrl: V volta a ser só V.
        e.tecla(ev(Tecla::CtrlEsquerdo, false), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }

    #[test]
    fn soltar_um_ctrl_com_o_outro_preso_mantem_o_ctrl() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        e.tecla(ev(Tecla::CtrlDireito, true), true, || true);
        e.tecla(ev(Tecla::CtrlEsquerdo, false), true, || true);
        assert!(e.tecla(ev(Tecla::V, true), true, || true).is_some());
    }

    #[test]
    fn combinacoes_com_shift_alt_ou_win_nao_sao_tratadas() {
        for i in 0..6u8 {
            let mut e = com_senha();
            e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
            e.tecla(ev(Tecla::OutroModificador(i), true), true, || true);
            assert_eq!(
                e.tecla(ev(Tecla::V, true), true, || true),
                None,
                "modificador {i}"
            );
            e.tecla(ev(Tecla::OutroModificador(i), false), true, || true);
            assert!(
                e.tecla(ev(Tecla::V, true), true, || true).is_some(),
                "modificador {i} solto"
            );
        }
    }

    #[test]
    fn modo_legado_usa_os_modificadores_do_evento() {
        let mut e = com_senha();
        let v = Evento {
            tecla: Tecla::V,
            descendo: true,
            ctrl_no_evento: true,
            outro_no_evento: false,
        };
        assert!(e.tecla(v, true, || true).is_some());
        let v_shift = Evento {
            outro_no_evento: true,
            ..v
        };
        assert_eq!(e.tecla(v_shift, true, || true), None);
    }

    #[test]
    fn sem_texto_recebido_nada_muda() {
        let mut e = Estado::default();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }

    #[test]
    fn texto_com_quebra_de_linha_controle_vazio_ou_longo_nao_e_digitado() {
        for ruim in ["", "linha1\nlinha2", "senha\r", "a\tb", "x\u{7}"] {
            assert!(!texto_aceito(ruim), "{ruim:?}");
        }
        assert!(texto_aceito(&"a".repeat(MAX_CARACTERES)));
        assert!(!texto_aceito(&"a".repeat(MAX_CARACTERES + 1)));
        assert!(texto_aceito("çãé ñ 密码 com espaço"));
        let mut e = com_senha();
        e.texto_recebido(Some("linha1\nlinha2".to_owned()));
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(
            e.tecla(ev(Tecla::V, true), true, || true),
            None,
            "texto inválido esquece o anterior"
        );
    }

    #[test]
    fn imagem_ou_arquivo_esquece_o_texto_anterior() {
        let mut e = com_senha();
        e.texto_recebido(None);
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }

    #[test]
    fn tela_protegida_so_e_consultada_no_ctrl_v() {
        let mut e = com_senha();
        let mut consultas = 0;
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || {
            consultas += 1;
            true
        });
        e.tecla(ev(Tecla::Outra, true), true, || {
            consultas += 1;
            true
        });
        assert_eq!(consultas, 0);
        e.tecla(ev(Tecla::V, true), true, || {
            consultas += 1;
            true
        });
        assert_eq!(consultas, 1);
    }

    #[test]
    fn ctrl_v_repetido_digita_de_novo() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert!(e.tecla(ev(Tecla::V, true), true, || true).is_some());
        e.tecla(ev(Tecla::V, false), true, || true);
        assert!(e.tecla(ev(Tecla::V, true), true, || true).is_some());
    }

    // Regressão (revisão do PR #65): a área de transferência foi desligada na sessão com o teclado ainda liberado. O
    // texto guardado (talvez uma senha) não pode continuar disponível para o Ctrl+V.
    #[test]
    fn clipboard_desligado_na_hora_de_colar_nao_digita_e_apaga_o_texto() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), false, || true), None);
        // Religou a permissão: o texto antigo não volta; só um texto novo recebido depois.
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
        e.texto_recebido(Some("outra".to_owned()));
        assert_eq!(
            e.tecla(ev(Tecla::V, true), true, || true),
            Some("outra".to_owned())
        );
    }

    #[test]
    fn clipboard_desligado_apaga_ja_no_primeiro_evento_de_teclado() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::Outra, true), false, || true);
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }

    #[test]
    fn esquecer_apaga_o_texto() {
        let mut e = com_senha();
        e.esquecer();
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }

    #[test]
    fn indice_de_modificador_fora_da_faixa_nao_estoura() {
        let mut e = com_senha();
        e.tecla(ev(Tecla::OutroModificador(200), true), true, || true);
        e.tecla(ev(Tecla::CtrlEsquerdo, true), true, || true);
        assert_eq!(e.tecla(ev(Tecla::V, true), true, || true), None);
    }
}
