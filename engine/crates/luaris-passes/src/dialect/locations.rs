//! Sparse original-line mappings for dialect text that can be moved or expanded.
#[derive(Clone, Debug, Default)]
pub struct NormalizedSource {
    pub source: String,
    // Sorted output byte offsets. Adjacent runs on the same input line merge.
    origins: Vec<(usize, usize)>,
}

impl NormalizedSource {
    pub fn original_line(&self, byte: usize) -> Option<usize> {
        let index = self.origins.partition_point(|(start, _)| *start <= byte);
        index.checked_sub(1).map(|index| self.origins[index].1)
    }

    fn mark(&mut self, byte: usize, line: usize) {
        if self.origins.last().is_some_and(|entry| entry.1 == line) {
            return;
        }
        if self.origins.last().is_some_and(|entry| entry.0 == byte) {
            self.origins.pop();
        }
        self.origins.push((byte, line));
    }

    /// Generated syntax belongs to the source operation that introduced it.
    pub(super) fn generated(&mut self, text: &str, line: usize) {
        if text.is_empty() {
            return;
        }
        self.mark(self.source.len(), line);
        self.source.push_str(text);
    }

    /// Copying an original slice preserves every byte and its line boundaries.
    pub(super) fn copied(&mut self, text: &str, mut line: usize) {
        if text.is_empty() {
            return;
        }
        let start = self.source.len();
        self.mark(start, line);
        for (offset, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                line += 1;
                self.mark(start + offset + 1, line);
            }
        }
        self.source.push_str(text);
    }

    pub(super) fn append(&mut self, other: Self) {
        let start = self.source.len();
        for (offset, line) in other.origins {
            self.mark(start + offset, line);
        }
        self.source.push_str(&other.source);
    }

    /// Replace sorted, disjoint byte ranges. Generated text takes the line of
    /// the text it replaces; everything else keeps its own line.
    pub(super) fn edited(&self, edits: impl IntoIterator<Item = (usize, usize, String)>) -> Self {
        let mut output = Self::default();
        let mut cursor = 0;
        for (start, end, text) in edits {
            output.append(self.slice(cursor, start));
            output.generated(&text, self.original_line(start).unwrap_or(1));
            cursor = end;
        }
        output.append(self.slice(cursor, self.source.len()));
        output
    }

    pub(super) fn slice(&self, start: usize, end: usize) -> Self {
        let mut result = Self::default();
        if start == end {
            return result;
        }
        if let Some(line) = self.original_line(start) {
            result.mark(0, line);
        }
        let first = self.origins.partition_point(|(offset, _)| *offset <= start);
        let last = self.origins.partition_point(|(offset, _)| *offset < end);
        for &(offset, line) in &self.origins[first..last] {
            result.mark(offset - start, line);
        }
        result.source.push_str(&self.source[start..end]);
        result
    }

}

pub(super) struct SourceLines(Vec<usize>, usize);

impl SourceLines {
    pub(super) fn new(source: &str, first_line: usize) -> Self {
        Self(
            source
                .bytes()
                .enumerate()
                .filter_map(|(index, byte)| (byte == b'\n').then_some(index + 1))
                .collect(),
            first_line,
        )
    }

    pub(super) fn at(&self, offset: usize) -> usize {
        self.1 + self.0.partition_point(|start| *start <= offset)
    }
}
