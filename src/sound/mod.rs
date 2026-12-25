// SPDX-License-Identifier: GPL-3.0-or-later
//! Tunes embedded in the firmware, such as the boot chime.
//!
//! The firmware has no recorded sound. It synthesizes each note with the
//! Karplus-Strong plucked string algorithm: a delay line that is as long as the
//! period of the note is filled with noise, and is then played in a loop through
//! a filter that makes it decay. A tune is an array of notes with the parameters
//! of that loop.
//!
//! The parameters follow from the pitch and loudness of a note, so the decompiler
//! extracts a tune to a text file with one note per line. `ip32prom-tune`
//! converts that to assembly that the section source includes, and to a WAV file
//! to listen to.

use anyhow::{Context, Result, bail, ensure};
use std::fmt::Write;

/// Size of a note in the firmware
pub const NOTE_SIZE: usize = 32;

/// Sample rate that the notes are tuned for
const TUNING_RATE: f64 = 44100.0;

/// Sample rate that the firmware sets in the codec. It is lower than what the
/// notes are tuned for, so they sound about 4.5 semitones lower.
const PLAYBACK_RATE: u32 = 34000;

/// Number of stereo frames that each note is synthesized for. This is also in
/// the macro `tune_note`.
const DURATION: u32 = 88200;

/// Time in seconds until a note has decayed by 60 dB, at the tuning rate
const DECAY_TIME: f64 = 3.0;

/// Loudness is stored as a fraction of this amplitude
const MAX_AMPLITUDE: f64 = 32767.0;

/// Highest pitch and velocity in MIDI, plus one
const MIDI_RANGE: u32 = 128;

const PITCH_NAMES: [&str; 12] = [
    "C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B",
];

/// Parameters of the synthesizer for a note, as stored in the firmware
#[derive(Debug, Clone, PartialEq)]
struct Parameters {
    /// Length of the delay line in stereo frames
    period: u32,
    /// Number of stereo frames to synthesize
    duration: u32,
    /// Sample at which the note starts, with two samples per stereo frame
    start: u32,
    amplitude: f32,
    /// Gain of the loop
    gain: f32,
    /// Weight of the previous sample in the low-pass filter
    previous_weight: f32,
    /// Weight of the current sample in the low-pass filter
    current_weight: f32,
    /// Coefficient of the all-pass filter that delays by a fraction of a sample
    all_pass: f32,
}

/// Round to six decimals, like the values in the firmware
fn round_decimals(value: f64) -> f32 {
    ((value * 1e6).round() / 1e6) as f32
}

impl Parameters {
    fn decode(data: &[u8]) -> Self {
        let word = |i: usize| u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        let float = |i: usize| f32::from_bits(word(i));
        Parameters {
            period: word(0),
            duration: word(1),
            start: word(2),
            amplitude: float(3),
            gain: float(4),
            previous_weight: float(5),
            current_weight: float(6),
            all_pass: float(7),
        }
    }

    fn encode(&self) -> Vec<u8> {
        [
            self.period,
            self.duration,
            self.start,
            self.amplitude.to_bits(),
            self.gain.to_bits(),
            self.previous_weight.to_bits(),
            self.current_weight.to_bits(),
            self.all_pass.to_bits(),
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect()
    }
}

/// A note of a tune
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Note {
    /// Sample at which the note starts. There are two samples per stereo frame.
    pub start: u32,
    /// MIDI number of the pitch (60 is C4, which is middle C)
    pub pitch: u8,
    /// Loudness, from 0 to 127
    pub velocity: u8,
}

impl Note {
    /// Calculate the parameters of the synthesizer. The intermediate results that
    /// are rounded to single precision are the ones that are needed to get exactly
    /// the values in the firmware.
    fn parameters(&self) -> Parameters {
        let single = |value: f64| f64::from(value as f32);

        let frequency = single(440.0 * 2f64.powf((f64::from(self.pitch) - 69.0) / 12.0));
        let period = single(TUNING_RATE / frequency);
        let omega = 2.0 * std::f64::consts::PI * frequency / TUNING_RATE;

        // Gain in each period that gives the decay time
        let decay = single((-1000f64.ln() * period / TUNING_RATE / DECAY_TIME).exp());

        // An equal mix of two samples is the strongest low-pass filter. If a note
        // would decay too quickly with it, use a weaker one instead of a gain.
        let filter_gain = (omega / 2.0).cos();
        let (gain, previous_weight) = if decay <= filter_gain {
            (decay / filter_gain, 0.5)
        } else {
            let loss = 1.0 - single(decay * decay);
            let product = loss / (2.0 - 2.0 * single(omega.cos()));
            (1.0, 0.5 - (0.25 - product).sqrt())
        };

        // The filter delays by about as much as the weight of the previous sample
        let samples = (period - previous_weight).floor();
        let fraction = period - single(samples + previous_weight);

        Parameters {
            period: samples as u32,
            duration: DURATION,
            start: self.start,
            amplitude: (f64::from(self.velocity) / f64::from(MIDI_RANGE) * MAX_AMPLITUDE) as f32,
            gain: round_decimals(gain),
            previous_weight: round_decimals(previous_weight),
            current_weight: round_decimals(1.0 - previous_weight),
            all_pass: round_decimals((1.0 - fraction) / (1.0 + fraction)),
        }
    }

    /// Find the note that has the given parameters
    fn from_parameters(parameters: &Parameters) -> Result<Self> {
        let all_pass = f64::from(parameters.all_pass);
        let period = f64::from(parameters.period)
            + f64::from(parameters.previous_weight)
            + (1.0 - all_pass) / (1.0 + all_pass);
        let pitch = (69.0 + 12.0 * (TUNING_RATE / period / 440.0).log2()).round();
        let velocity =
            (f64::from(parameters.amplitude) * f64::from(MIDI_RANGE) / MAX_AMPLITUDE).round();

        let range = 0.0..f64::from(MIDI_RANGE);
        ensure!(
            range.contains(&pitch) && range.contains(&velocity),
            "Not a note: {:?}",
            parameters
        );
        let note = Note {
            start: parameters.start,
            pitch: pitch as u8,
            velocity: velocity as u8,
        };
        ensure!(
            note.parameters() == *parameters,
            "The parameters {:?} are not those of {:?}",
            parameters,
            note
        );
        Ok(note)
    }

    /// Name of the pitch, like "C#4"
    fn pitch_name(&self) -> String {
        let pitch = usize::from(self.pitch);
        format!("{}{}", PITCH_NAMES[pitch % 12], pitch as i32 / 12 - 1)
    }

    fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [start, pitch, velocity] = fields[..] else {
            bail!("Expected a start, a pitch, and a velocity");
        };
        let velocity = velocity
            .parse()
            .ok()
            .filter(|v| (1..MIDI_RANGE as u8).contains(v))
            .with_context(|| format!("Velocity {:?} is not from 1 to 127", velocity))?;
        Ok(Note {
            start: start
                .parse()
                .with_context(|| format!("Invalid start {:?}", start))?,
            pitch: parse_pitch(pitch).with_context(|| format!("Invalid pitch {:?}", pitch))?,
            velocity,
        })
    }
}

fn parse_pitch(name: &str) -> Option<u8> {
    let octave_start = name.find(|c: char| c == '-' || c.is_ascii_digit())?;
    let (name, octave) = name.split_at(octave_start);
    let index = PITCH_NAMES.iter().position(|n| *n == name)? as i32;
    let octave: i32 = octave.parse().ok().filter(|o| (-1..=9).contains(o))?;
    u8::try_from((octave + 1) * 12 + index)
        .ok()
        .filter(|pitch| u32::from(*pitch) < MIDI_RANGE)
}

/// A tune in the firmware
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tune {
    pub notes: Vec<Note>,
}

impl Tune {
    /// Decode a tune with the given number of notes. This fails if the notes can't
    /// be reproduced exactly.
    pub fn decode(data: &[u8], notes: usize) -> Result<Self> {
        ensure!(notes > 0, "A tune needs at least one note");
        ensure!(data.len() / NOTE_SIZE >= notes, "Tune data is too short");
        let notes = data
            .chunks(NOTE_SIZE)
            .take(notes)
            .map(|data| Note::from_parameters(&Parameters::decode(data)))
            .collect::<Result<_>>()?;
        Ok(Tune { notes })
    }

    pub fn encode(&self) -> Vec<u8> {
        self.notes
            .iter()
            .flat_map(|note| note.parameters().encode())
            .collect()
    }

    /// Number of samples that the firmware plays. Like the firmware, this adds the
    /// duration as if it were in samples, so the last notes are cut short.
    fn length(&self) -> u32 {
        self.notes.iter().map(|n| n.start).max().unwrap_or(0) + DURATION
    }

    /// Format as a text file
    pub fn to_text(&self, name: &str) -> String {
        let mut out = format!(
            "# {}\n\
             #\n\
             # Start: when the note starts. The firmware plays 68000 of these per second.\n\
             # Pitch: C4 is middle C. The firmware plays it about 4.5 semitones lower.\n\
             # Velocity: loudness, from 1 to 127.\n\
             #\n\
             # Start  Pitch  Velocity\n",
            name
        );
        for note in &self.notes {
            writeln!(
                out,
                "{:>7}  {:<5}  {:>8}",
                note.start,
                note.pitch_name(),
                note.velocity
            )
            .expect("writing to a string can't fail");
        }
        out
    }

    /// Parse a text file. Lines that start with `#` are comments.
    pub fn from_text(text: &str) -> Result<Self> {
        let notes = text
            .lines()
            .enumerate()
            .map(|(i, line)| (i + 1, line.trim()))
            .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
            .map(|(i, line)| {
                let note = Note::parse(line).with_context(|| format!("Line {}", i))?;
                // Limits a tune to about 15 seconds
                ensure!(note.start < 1_000_000, "Line {}: the start is too late", i);
                Ok(note)
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(!notes.is_empty(), "A tune needs at least one note");
        Ok(Tune { notes })
    }

    /// Convert to assembly. This defines the constants that the code needs, and a
    /// macro `<name>_data` that emits the notes.
    pub fn to_assembly(&self, name: &str) -> Result<String> {
        let prefix = name.to_uppercase();
        let parameters: Vec<_> = self.notes.iter().map(Note::parameters).collect();
        let max_period = parameters.iter().map(|p| p.period).max().unwrap_or(0);

        let mut out = String::new();
        writeln!(
            out,
            "/* Generated from {}.txt by ip32prom-tune */\n\
             #define {}_NOTES {}\n\
             #define {}_LENGTH {}\n\
             #define {}_MAX_PERIOD {}\n\n\
             .macro {}_data",
            name,
            prefix,
            self.notes.len(),
            prefix,
            self.length(),
            prefix,
            max_period,
            name
        )?;
        for (note, p) in self.notes.iter().zip(&parameters) {
            writeln!(
                out,
                "\ttune_note period={}, start={}, amplitude={:?}, gain={:?}, previous={:?}, current={:?}, all_pass={:?}\t/* {} */",
                p.period,
                p.start,
                p.amplitude,
                p.gain,
                p.previous_weight,
                p.current_weight,
                p.all_pass,
                note.pitch_name()
            )?;
        }
        writeln!(out, ".endm")?;
        Ok(out)
    }

    /// Synthesize the tune like the firmware does, as alternating samples of the
    /// left and right channel. The firmware doesn't initialize the seed of the
    /// noise, so what it plays is not exactly the same.
    fn synthesize(&self) -> Vec<i32> {
        let mut out = vec![0i32; self.length() as usize];
        let mut seed = 1i32;
        for note in &self.notes {
            let p = note.parameters();
            let mut line = noise(p.period as usize, p.amplitude, &mut seed);
            let (mut previous, mut filtered, mut delayed) = (0f32, 0f32, 0f32);
            // Each sample is added to both channels. The duration is counted per
            // channel but the length isn't, so notes run past the end of the tune.
            for (i, frame) in out[p.start as usize..]
                .chunks_mut(2)
                .take(p.duration as usize)
                .enumerate()
            {
                let slot = &mut line[i % p.period as usize];
                let sample = *slot;
                for channel in frame {
                    *channel += sample as i32;
                }
                let mixed = (p.current_weight * sample + p.previous_weight * previous) * p.gain;
                delayed = p.all_pass * mixed + filtered - p.all_pass * delayed;
                *slot = delayed;
                previous = sample;
                filtered = mixed;
            }
        }
        out
    }

    /// Synthesize the tune to a WAV file
    pub fn to_wav(&self) -> Vec<u8> {
        const CHANNELS: u16 = 2;
        const SAMPLE_SIZE: u16 = 2;
        let mut samples = self.synthesize();
        samples.truncate(samples.len() / 2 * 2);
        let size = samples.len() as u32 * u32::from(SAMPLE_SIZE);
        let frame_size = CHANNELS * SAMPLE_SIZE;

        let mut out = Vec::with_capacity(44 + size as usize);
        out.extend(b"RIFF");
        out.extend((36 + size).to_le_bytes());
        out.extend(b"WAVEfmt ");
        out.extend(16u32.to_le_bytes());
        out.extend(1u16.to_le_bytes()); // PCM
        out.extend(CHANNELS.to_le_bytes());
        out.extend(PLAYBACK_RATE.to_le_bytes());
        out.extend((PLAYBACK_RATE * u32::from(frame_size)).to_le_bytes());
        out.extend(frame_size.to_le_bytes());
        out.extend((SAMPLE_SIZE * 8).to_le_bytes());
        out.extend(b"data");
        out.extend(size.to_le_bytes());
        for sample in samples {
            let sample = sample.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
            out.extend(sample.to_le_bytes());
        }
        out
    }
}

/// Fill a delay line with noise that has no DC offset and the given peak
fn noise(length: usize, amplitude: f32, seed: &mut i32) -> Vec<f32> {
    let mut line: Vec<f32> = (0..length)
        .map(|_| {
            *seed = (seed.wrapping_mul(1103515245).wrapping_add(12345) >> 1) - 1;
            (*seed as f32 / 2f32.powi(31) - 0.5) * 2.0
        })
        .collect();
    let mean = line.iter().sum::<f32>() / length as f32;
    let peak = line.iter().fold(0f32, |max, s| max.max((s - mean).abs()));
    for sample in &mut line {
        *sample = (*sample - mean) * (amplitude / peak);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "# comment\n\n0 C4 28\n 6013  G4 26\n12026 B5 55\n";

    #[test]
    fn parameters_match_firmware() {
        // First note of the tune at 0x81054394
        let data: Vec<u8> = [
            0x0000002cu32,
            0x00015888,
            0x00000000,
            0x465bfe48,
            0x3f800000,
            0x3ec1ca3a,
            0x3f1f1ae3,
            0x3f13e36d,
        ]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
        let tune = Tune::decode(&data, 1).unwrap();
        assert_eq!(tune.notes[0].pitch_name(), "B5");
        assert_eq!(tune.notes[0].velocity, 55);
        assert_eq!(tune.encode(), data);
        assert!(Tune::decode(&data, 2).is_err());
    }

    #[test]
    fn every_pitch_round_trips() {
        for pitch in 0..128 {
            let note = Note {
                start: 0,
                pitch,
                velocity: 64,
            };
            let p = note.parameters();
            assert!(p.period > 0 && p.all_pass.is_finite(), "{:?}", p);
            assert_eq!(Note::from_parameters(&p).unwrap(), note);
            assert_eq!(parse_pitch(&note.pitch_name()), Some(pitch));
        }
    }

    #[test]
    fn text_round_trips() {
        let tune = Tune::from_text(TEXT).unwrap();
        assert_eq!(tune.notes.len(), 3);
        assert_eq!(tune.length(), 12026 + DURATION);
        assert_eq!(Tune::from_text(&tune.to_text("test")).unwrap(), tune);
    }

    #[test]
    fn invalid_text() {
        for text in [
            "", "0 C4", "0 H4 10", "0 C 10", "0 G#9 10", "0 C4 0", "0 C4 128", "-1 C4 10",
        ] {
            assert!(Tune::from_text(text).is_err(), "{:?}", text);
        }
    }

    #[test]
    fn wav_size() {
        let tune = Tune::from_text(TEXT).unwrap();
        assert_eq!(tune.to_wav().len(), 44 + 2 * (12026 + DURATION as usize));
    }
}
